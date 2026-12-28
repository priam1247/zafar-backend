#!/usr/bin/env python3
"""Serve library files from the X Systems panel instead of the Cloudflare Worker.

Path:  Drime --(this service)--> student's browser
The Worker is not involved at any point.

What it does with a request
--------------------------
    GET /dl/drime/{fileId}?exp=..&sig=..&name=..&ticket=..

1. Verify `sig`, an HMAC-SHA256 over "drime.{fileId}.{exp}.{ticket}" using
   STREAM_DL_SECRET. The ticket is inside the signature so it cannot be stripped
   to skip the allowance.
2. Refuse an expired `exp` and a syntactically malformed Range (416) — both
   before anything is fetched or charged.
3. Open the Drime download. If Drime cannot serve the file, nothing has been
   charged yet: claiming first used to burn a student's allowance on a 502.
4. POST {CLAIM_URL}/drive/claim/{ticket} — the one and only place an allowance is
   spent. Its 429 and Retry-After are passed through unchanged.
5. Stream from Drime with the Range header forwarded, so a dropped connection
   resumes instead of restarting.

Only Python's standard library plus gunicorn is used. No requests, no Flask, no
FastAPI: a missing import on this host would stop the service from starting,
which is a worse failure than any single feature being unavailable.

Configuration is read from the server's .env file, because this panel has no
variables tab (see README.md).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import mimetypes
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

logger = logging.getLogger("panel_downloader")

DEFAULT_DRIME_API = "https://app.drime.cloud/api/v1"
CHUNK = 64 * 1024
CLAIM_TIMEOUT = 10.0
UPSTREAM_TIMEOUT = 60.0
MAX_FILE_ID = 256
# Same shape as the browser string used by the working uploader. Drime, like most
# file hosts, refuses the default "Python-urllib/3.x" agent.
BROWSER_UA = (
    "Mozilla/5.0 (Linux; Android 13; Termux) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36"
)


# --- configuration --------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    """Everything the service needs, resolved once per request.

    Read from the environment every time rather than cached: this host restarts
    rarely and a wrong secret must be fixable by editing .env and restarting,
    with no chance of a stale value hiding the fix.
    """

    secret: str
    claim_url: str
    drime_api_key: str
    drime_api_base: str
    allowed_origins: str
    drime_workspace_id: str = "0"

    @property
    def ready(self) -> bool:
        return bool(self.secret and self.claim_url and self.drime_api_key)


def load_env_file(path: str) -> dict[str, str]:
    """Parse a .env file. Real environment variables always win.

    Accepts `KEY=value`, `KEY="value"`, `export KEY=value`, comments and blank
    lines. Values are NOT shell-expanded: a secret containing `$` or a backtick
    must survive intact, because a mangled signing secret produces a 403 that
    looks like a wrong password.
    """
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        return values
    except OSError:
        logger.warning("could not read %s", path)
        return values

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def config_from(env: dict[str, str] | None = None, env_file: str | None = None) -> Config:
    env = os.environ if env is None else env
    file_values = load_env_file(env_file or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

    def get(name: str, default: str = "") -> str:
        # Process environment first (so the host can override without editing a
        # file), then .env, then the default.
        value = env.get(name)
        if value is None or not str(value).strip():
            value = file_values.get(name, default)
        return str(value).strip()

    return Config(
        secret=get("STREAM_DL_SECRET"),
        claim_url=get("CLAIM_URL"),
        drime_api_key=get("DRIME_API_KEY"),
        drime_api_base=get("DRIME_API_BASE", DEFAULT_DRIME_API).rstrip("/"),
        allowed_origins=get("ALLOWED_ORIGINS"),
        drime_workspace_id=get("DRIME_WORKSPACE_ID", "0") or "0",
    )


# --- signature ------------------------------------------------------------------


def expected_signature(secret: str, source: str, file_id: str, expiry: str, ticket: str) -> str:
    message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
    return base64.urlsafe_b64encode(
        hmac.new(secret.encode(), message, hashlib.sha256).digest()
    ).decode().rstrip("=")


def verify_signature(secret: str, source: str, file_id: str, expiry: str,
                     signature: str, ticket: str) -> bool:
    """Constant-time check. The ticket is part of the message on purpose."""
    if not secret or not signature:
        return False
    return hmac.compare_digest(
        expected_signature(secret, source, file_id, expiry, ticket), signature
    )


def is_expired(expiry: str, now: float | None = None) -> bool:
    try:
        expiry_seconds = int(expiry)
    except (TypeError, ValueError):
        return True
    return (now if now is not None else time.time()) > expiry_seconds


# --- byte ranges ----------------------------------------------------------------


@dataclass(frozen=True)
class ByteRange:
    start: int
    end: int  # inclusive, as HTTP defines it

    def header(self, total: int) -> str:
        return f"bytes {self.start}-{self.end}/{total}"


def parse_range(range_header: str | None, total: int) -> tuple[ByteRange | None, int]:
    """Return (range, status). (None, 200) means send the whole file.

    A suffix range ("bytes=-500", the last 500 bytes) is honoured because that is
    exactly how a client checks a resumed download is complete; getting it wrong
    makes resume look broken. 416 means "unsatisfiable" and must never be
    answered with a whole file, or a client appends a full copy onto its partial
    download and corrupts it.
    """
    if not range_header or total <= 0:
        return None, 200

    spec = range_header.split("=", 1)[-1].split(",", 1)[0].strip()
    first, sep, last = spec.partition("-")
    if not sep:
        return None, 416
    try:
        if not first:
            length = int(last)
            if length <= 0:
                return None, 416
            start, end = max(0, total - length), total - 1
        else:
            start = int(first)
            end = int(last) if last else total - 1
    except ValueError:
        return None, 416

    if start >= total or start < 0 or end < start:
        return None, 416
    return ByteRange(start, min(end, total - 1)), 206


def well_formed_range(range_header: str | None) -> bool:
    """True when a Range header is syntactically a single byte range.

    Total-independent counterpart of parse_range(): the student's Range is
    checked *before* Drime is fetched or an allowance is claimed, so a garbage
    header ("bytes=abc", "bytes=5-2", "bytes=-0", "nonsense") is a clean 416
    instead of a forwarded request that fails upstream as an unexplained 502.
    Whether the range fits the actual file can only be known once Drime
    answers — that stays Drime's 416 plus verify_upstream_range(). Only the
    first spec of a multi-range header is validated; the header itself is
    still forwarded unchanged.
    """
    if not range_header:
        return True
    unit, sep, spec = range_header.partition("=")
    if not sep or unit.strip().lower() != "bytes":
        return False
    spec = spec.split(",", 1)[0].strip()
    first, dash, last = spec.partition("-")
    if not dash or (not first and not last):
        return False

    def _digits(text: str) -> bool:
        return text.isascii() and text.isdigit()

    if first and not _digits(first):
        return False
    if last and not _digits(last):
        return False
    if not first:
        return int(last) > 0  # suffix range: "bytes=-0" asks for nothing
    if last:
        return int(last) >= int(first)
    return True


def verify_upstream_range(range_header: str | None, response) -> bool:
    """Check the upstream honoured the range we asked for.

    Forwarding `Range` and then trusting the reply is not safe: if upstream
    ignores it and sends the whole file with 200, a client that resumed appends a
    full copy onto its partial download and the file is silently corrupt. If it
    answers 206 with a different window than we asked for, the same happens one
    byte at a time. So the answer is checked, and anything unexpected is treated
    as a server error rather than passed on as if it were fine.
    """
    if not range_header:
        return response.status_code == 200

    if response.status_code != 206:
        return False

    content_range = response.headers.get("Content-Range") or ""
    asked = range_header.split("=", 1)[-1].split(",", 1)[0].strip()
    first, _, last = asked.partition("-")
    try:
        start = int(first) if first else None
        end = int(last) if last else None
    except ValueError:
        return False

    try:
        unit, _, spec = content_range.partition(" ")
        if unit.lower() != "bytes":
            return False
        window, _, total_text = spec.partition("/")
        got_start, _, got_end = window.partition("-")
        got_start, got_end = int(got_start), int(got_end)
        total = int(total_text) if total_text.strip() else None
    except ValueError:
        return False

    if start is None:
        # A suffix request ("bytes=-500"): the reply must end at the last byte.
        return total is not None and got_end == total - 1 and end is not None and (
            got_start == max(0, total - end)
        )
    if got_start != start:
        return False
    if end is not None and got_end != end:
        return False
    return True


# --- the allowance --------------------------------------------------------------


def claim(claim_url: str, ticket: str, timeout: float = CLAIM_TIMEOUT) -> tuple[int, str]:
    """Spend the allowance for this ticket. Returns (status, retry_after).

    200 proceed · 429 allowance gone (pass Retry-After through) · 403 rejected ·
    503 no CLAIM_URL configured · 502 could not reach the API.
    """
    if not claim_url:
        logger.error("CLAIM_URL is not set; refusing to serve uncharged bytes")
        return 503, ""
    request = urllib.request.Request(
        f"{claim_url.rstrip('/')}/drive/claim/{urllib.parse.quote(ticket, safe='')}",
        data=b"",
        method="POST",
        headers={"Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            retry_after = response.headers.get("Retry-After", "")
    except urllib.error.HTTPError as exc:
        status = exc.code
        retry_after = (exc.headers or {}).get("Retry-After", "")
    except (urllib.error.URLError, OSError, ValueError):
        logger.exception("claim request failed")
        return 502, ""

    if status in (200, 204):
        return 200, ""
    if status == 429:
        return 429, retry_after or "3600"
    if status == 403:
        return 403, ""
    logger.error("claim returned %s", status)
    return 502, ""


# --- fetching from Drime --------------------------------------------------------


class UpstreamError(RuntimeError):
    """Upstream could not serve the file.

    `status` is what the client gets. `upstream_status` and `upstream_detail` are
    what the *server* said; they go to the log, never to the browser.
    """

    def __init__(self, message: str, status: int = 502,
                 upstream_status: int | None = None, upstream_detail: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.upstream_status = upstream_status
        self.upstream_detail = upstream_detail


class Upstream:
    """An open Drime response, with the few attributes the streaming code needs."""

    def __init__(self, raw, status: int, headers) -> None:
        self._raw = raw
        self.status_code = status
        self.headers = headers

    def iter_bytes(self, size: int = CHUNK):
        while True:
            chunk = self._raw.read(size)
            if not chunk:
                return
            yield chunk

    def close(self) -> None:
        try:
            self._raw.close()
        except Exception:  # noqa: BLE001 - closing must never mask the result
            logger.debug("upstream close failed", exc_info=True)


def _redact(text: str, secret: str) -> str:
    """Never let a secret reach the browser, even if the far side echoes it back."""
    if secret and secret in text:
        text = text.replace(secret, "[redacted]")
    return text


class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect without carrying the API key onto the next host.

    Drime answers a download with a redirect to presigned S3 storage. That URL
    already authorises itself with query parameters. Sending the Bearer header
    as well makes S3 refuse the whole request:

        Only one auth mechanism allowed; only the X-Amz-Algorithm query
        parameter, Signature query string parameter or the Authorization header
        should be specified

    A browser drops the header when the host changes, which is why the Worker
    works and this did not. Range and Accept survive, because S3 needs them.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        following = super().redirect_request(req, fp, code, msg, headers, newurl)
        # Only when the host actually changes. A redirect within the same host is
        # still the same authorization realm, and stripping the key there would
        # break an API that legitimately redirects internally.
        same_host = (
            urllib.parse.urlsplit(newurl).netloc
            == urllib.parse.urlsplit(req.full_url).netloc
        )
        if following is not None and not same_host:
            for name in list(following.headers):
                if name.lower() == "authorization":
                    del following.headers[name]
            for name in list(following.unredirected_hdrs):
                if name.lower() == "authorization":
                    del following.unredirected_hdrs[name]
        return following


def open_upstream(request: urllib.request.Request, timeout: float):
    """Fetch through the redirect policy that drops the key on a redirect.

    An opener per call, because the policy is per-request and this runs on
    several threads.
    """
    return urllib.request.build_opener(_DropAuthOnRedirect).open(request, timeout=timeout)


def open_drime(config: Config, file_id: str, range_header: str | None) -> Upstream:
    if not config.drime_api_key:
        raise UpstreamError("Drime is not configured on this host", 503)

    # This must look like a browser request, because that is what the code that
    # already works against Drime sends. Python's default User-Agent
    # ("Python-urllib/3.x") is refused by this class of endpoint, and the refusal
    # arrives as a 403 that says nothing about the key.
    headers = {
        "Authorization": f"Bearer {config.drime_api_key}",
        "Accept": "application/octet-stream, application/pdf, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "User-Agent": BROWSER_UA,
    }
    if range_header:
        headers["Range"] = range_header
    url = (
        f"{config.drime_api_base}/file-entries/download/{urllib.parse.quote(file_id, safe='')}"
        f"?workspaceId={config.drime_workspace_id}"
    )
    request = urllib.request.Request(url, headers=headers)
    try:
        raw = open_upstream(request, UPSTREAM_TIMEOUT)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            body = exc.read() or b""
            detail = body.decode("utf-8", "replace").strip()[:300]
        except Exception:  # noqa: BLE001 - a diagnostic must never mask the error
            detail = ""
        finally:
            exc.close()
        detail = _redact(detail, config.drime_api_key)
        logger.warning("Drime answered %s for %s: %s", exc.code, file_id, detail or "(no body)")
        if exc.code == 416:
            raise UpstreamError("Range not satisfiable", 416, exc.code, detail) from exc
        if exc.code in (401, 403):
            raise UpstreamError("Could not fetch the file from Drime", 502, exc.code, detail) from exc
        if exc.code == 404:
            raise UpstreamError("File not found on Drime", 404, exc.code, detail) from exc
        if exc.code == 429:
            raise UpstreamError("Drime is rate limiting this server", 502, exc.code, detail) from exc
        raise UpstreamError("Could not fetch the file from Drime", 502, exc.code, detail) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        logger.warning("Drime unreachable for %s: %s", file_id, exc)
        raise UpstreamError("Could not reach Drime", 502, None, str(exc)[:200]) from exc

    content_type = (raw.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    # An HTML body here is an error page, not a PDF. Passing it through is how a
    # student ends up with a file that will not open.
    if content_type == "text/html":
        raw.close()
        raise UpstreamError("Drime returned a page instead of the file", 502)
    if raw.status not in (200, 206):
        raw.close()
        raise UpstreamError("Could not fetch the file from Drime", 502)
    upstream = Upstream(raw, raw.status, raw.headers)
    if not verify_upstream_range(range_header, upstream):
        # Never hand a mismatched body to a client that will append it.
        upstream.close()
        raise UpstreamError("Drime did not honour the range request", 502)
    return upstream


# --- responses ------------------------------------------------------------------


def content_disposition(name: str, fallback: str) -> str:
    """An attachment filename that is safe for any client.

    Both an ASCII fallback and RFC 5987 `filename*` are sent: the ASCII one keeps
    old clients working, and the encoded one preserves the real name instead of
    turning it into question marks.
    """
    clean = (name or fallback or "file").replace("\\", "_").replace("/", "_")
    clean = "".join(ch for ch in clean if ch >= " " and ch != "\x7f").strip() or "file"
    ascii_name = clean.encode("ascii", "replace").decode("ascii").replace("?", "_")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{urllib.parse.quote(clean)}'


def cors_headers(origin: str | None, allowed_csv: str) -> dict[str, str]:
    """Echo only an allowed origin. A download is a plain GET, so no preflight
    credentials are involved and `*` would be harmless — but echoing a specific
    origin keeps the same rule the rest of the API follows."""
    allowed = [item.strip().rstrip("/") for item in (allowed_csv or "").split(",") if item.strip()]
    if origin and (origin.rstrip("/") in allowed):
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Expose-Headers": "Accept-Ranges, Content-Range, Content-Length",
            "Vary": "Origin",
        }
    return {}


def base_headers(origin: str | None, config: Config) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }
    headers.update(cors_headers(origin, config.allowed_origins))
    return headers


class Reply:
    """A response, framework-free, so the logic above never depends on a library."""

    def __init__(self, status: int, headers: dict[str, str], body: bytes = b"", stream=None):
        self.status = status
        self.headers = headers
        self.body = body
        self.stream = stream

    def payload(self):
        return self.stream if self.stream is not None else [self.body]


def _error(status: int, message: str, config: Config, origin: str | None,
           extra: dict[str, str] | None = None) -> Reply:
    import json

    headers = base_headers(origin, config)
    headers["Content-Type"] = "application/json"
    headers.update(extra or {})
    return Reply(status, headers, json.dumps({"detail": message}).encode())


# --- the route ------------------------------------------------------------------


def handle_download(query: dict[str, list[str]], headers: dict[str, str], range_header: str | None,
                    source: str, file_id: str, config: Config) -> Reply:
    """The whole contract for one download, with no web framework in the way."""
    origin = headers.get("origin")

    def param(name: str) -> str:
        return (query.get(name) or [""])[0]

    expiry, signature, ticket = param("exp"), param("sig"), param("ticket")
    name = param("name") or f"{file_id}.pdf"

    if source != "drime":
        return _error(404, "Not found", config, origin)
    if len(file_id) > MAX_FILE_ID:
        return _error(404, "Not found", config, origin)
    if not ticket or not signature or not expiry:
        return _error(403, "Missing or invalid signature", config, origin)
    # Signature before anything else: a bad link costs nothing and reveals nothing.
    if not verify_signature(config.secret, source, file_id, expiry, signature, ticket):
        return _error(403, "Invalid signature", config, origin)
    if is_expired(expiry):
        return _error(403, "Link expired - request a fresh one", config, origin)
    if not well_formed_range(range_header):
        # A malformed Range is the client's bug, answered 416 before Drime is
        # fetched or an allowance is spent — never forwarded upstream to fail
        # there as an unexplained 502.
        return _error(416, "Range not satisfiable", config, origin)

    # Open Drime BEFORE claiming. Claiming first charged the allowance even
    # when Drime then refused the file (bad key, outage, HTML error page), so
    # a student paid a Books unit for a download that never existed. Opening
    # only reads response headers; no body bytes move until the claim below
    # has passed, and a refused claim closes the upstream unread.
    try:
        upstream = open_drime(config, file_id, range_header)
    except UpstreamError as exc:
        # Say what the far side said, and log it. A generic message sent someone
        # hunting through configuration when the file itself was the problem.
        logger.warning("download %s failed: status=%s upstream=%s detail=%s",
                       file_id, exc.status, exc.upstream_status, exc.upstream_detail or "-")
        return _error(exc.status, str(exc), config, origin)

    status, retry_after = claim(config.claim_url, ticket)
    if status != 200:
        upstream.close()
        if status == 429:
            # The student must be told when to come back, not that something broke.
            return _error(429, "Daily download limit reached", config, origin,
                          {"Retry-After": retry_after} if retry_after else None)
        if status == 403:
            return _error(403, "This download link is no longer valid", config, origin)
        if status == 503:
            return _error(503, "Download service is not configured", config, origin)
        return _error(502, "The download could not be started. Please try again.", config, origin)

    response_headers = base_headers(origin, config)
    response_headers["Content-Disposition"] = content_disposition(name, file_id)
    response_headers["Accept-Ranges"] = "bytes"
    response_headers["Content-Type"] = (
        upstream.headers.get("Content-Type") or mimetypes.guess_type(name)[0] or "application/pdf"
    )
    for header in ("Content-Range", "Content-Length"):
        if upstream.headers.get(header):
            response_headers[header] = upstream.headers[header]

    def body():
        try:
            yield from upstream.iter_bytes()
        finally:
            upstream.close()

    return Reply(upstream.status_code, response_headers, stream=body())
