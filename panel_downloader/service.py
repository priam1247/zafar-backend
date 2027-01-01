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
import json
import logging
import mimetypes
import os
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

logger = logging.getLogger("panel_downloader")

DEFAULT_DRIME_API = "https://app.drime.cloud/api/v1"
# Drime root folders per account, for the startup listing check only.
# Panel numbering is the reverse of the backend's: account 1 below is
# BOOKS, account 2 is troy website. Defaults match the backend's roots.
DEFAULT_BOOKS_ROOT_ID = "1016158780"
DEFAULT_TROY_ROOT_ID = "1476647325"
DEFAULT_LIBRARY_TTL_SECONDS = 3600  # library snapshot freshness window
CHUNK = 64 * 1024
CLAIM_TIMEOUT = 10.0
# Bump on every panel code change: /healthz reports it, which is the only way
# to confirm from a browser that a manual upload actually landed.
PANEL_CODE_VERSION = 8
# Pauses before claim retries (total attempts = 1 + len(...)). The backend
# sleeps on its free tier, so the first claim after a wake-up often fails
# while it boots; the claim is idempotent, so repeating it is safe.
# Definitive answers (403, 429) are never retried -- see claim().
CLAIM_RETRY_DELAYS = (2.0, 4.0, 8.0, 16.0)
_CLAIM_RETRYABLE_STATUSES = (502, 503, 504)
UPSTREAM_TIMEOUT = 60.0
MAX_FILE_ID = 256
DEFAULT_CACHE_MAX_BYTES = 2_000_000_000  # ~2 GB of the panel's 20 GB disk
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
    # The library spans two Drime accounts. DRIME_API_KEY is the level the
    # panel has always used ("secondary school BOOKS", Priam Chioko);
    # DRIME2_API_KEY is the newer "troy website" account (Priam Zafar) that
    # replaced Google Drive. A file hash exists under only one account's
    # key, so downloads try each key until one serves the file.
    drime2_api_key: str = ""
    drime_workspace_id: str = "0"
    cache_dir: str = ""
    cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES
    # Root folder per account for the startup listing check (see
    # account_slots). Defaults are the two accounts' roots as configured
    # on the backend.
    drime_books_root_id: str = DEFAULT_BOOKS_ROOT_ID
    drime_troy_root_id: str = DEFAULT_TROY_ROOT_ID
    # How long a library snapshot counts as fresh before a rebuild is due.
    library_ttl_seconds: int = DEFAULT_LIBRARY_TTL_SECONDS

    @property
    def ready(self) -> bool:
        return bool(self.secret and self.claim_url and self.drime_api_key)

    def drime_api_keys(self) -> list[str]:
        """Every configured Drime account key, primary first, de-duplicated."""
        return [k for k in dict.fromkeys([self.drime_api_key, self.drime2_api_key]) if k]

    def account_slots(self) -> tuple[tuple[int, str, str, str], ...]:
        """(number, label, api_key, root_id) per Drime account, panel numbering.

        1 is DRIME_API_KEY ("secondary school BOOKS"), 2 is DRIME2_API_KEY
        ("troy website") -- the reverse of the backend's numbering, which
        is why every log line names the account instead of trusting the
        reader to know. Root ids feed the startup listing check.
        """
        return (
            (1, "secondary school BOOKS", self.drime_api_key, self.drime_books_root_id),
            (2, "troy website", self.drime2_api_key, self.drime_troy_root_id),
        )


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


def _env_int(get, name: str, default: int) -> int:
    try:
        return int(get(name, str(default)))
    except (TypeError, ValueError):
        return default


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
        drime2_api_key=get("DRIME2_API_KEY"),
        drime_api_base=get("DRIME_API_BASE", DEFAULT_DRIME_API).rstrip("/"),
        allowed_origins=get("ALLOWED_ORIGINS"),
        drime_workspace_id=get("DRIME_WORKSPACE_ID", "0") or "0",
        drime_books_root_id=get("DRIME_BOOKS_ROOT_ID", DEFAULT_BOOKS_ROOT_ID),
        drime_troy_root_id=get("DRIME_TROY_ROOT_ID", DEFAULT_TROY_ROOT_ID),
        library_ttl_seconds=_env_int(
            get, "PANEL_LIBRARY_TTL_SECONDS", DEFAULT_LIBRARY_TTL_SECONDS
        ),
        cache_dir=get("PANEL_CACHE_DIR")
        or os.path.join(os.path.dirname(os.path.abspath(__file__)), "cache"),
        cache_max_bytes=max(
            0, _env_int(get, "PANEL_CACHE_MAX_BYTES", DEFAULT_CACHE_MAX_BYTES)
        ),
    )


# --- signature ------------------------------------------------------------------


def expected_signature(secret: str, file_id: str, expiry: str, ticket: str) -> str:
    message = f"drime.{file_id}.{expiry}.{ticket}".encode()
    return base64.urlsafe_b64encode(
        hmac.new(secret.encode(), message, hashlib.sha256).digest()
    ).decode().rstrip("=")


def verify_signature(secret: str, file_id: str, expiry: str,
                     signature: str, ticket: str) -> bool:
    """Constant-time check. The ticket is part of the message on purpose."""
    if not secret or not signature:
        return False
    return hmac.compare_digest(
        expected_signature(secret, file_id, expiry, ticket), signature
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

    Transient failures -- a network error, or the backend platform answering
    502/503/504 while the API wakes from sleep -- are retried with backoff
    (CLAIM_RETRY_DELAYS). The claim is idempotent, so repeating it cannot
    double-charge; definitive answers (403, 429) are never retried.
    """
    if not claim_url:
        logger.error("CLAIM_URL is not set; refusing to serve uncharged bytes")
        return 503, ""
    url = f"{claim_url.rstrip('/')}/drive/claim/{urllib.parse.quote(ticket, safe='')}"
    attempts = 1 + len(CLAIM_RETRY_DELAYS)
    for attempt in range(attempts):
        request = urllib.request.Request(
            url, data=b"", method="POST", headers={"Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
                retry_after = response.headers.get("Retry-After", "")
        except urllib.error.HTTPError as exc:
            status = exc.code
            retry_after = (exc.headers or {}).get("Retry-After", "")
        except (urllib.error.URLError, OSError):
            if attempt + 1 < attempts:
                logger.info(
                    "claim request failed (attempt %s of %s); retrying",
                    attempt + 1, attempts,
                )
                time.sleep(CLAIM_RETRY_DELAYS[attempt])
                continue
            logger.exception("claim request failed")
            return 502, ""
        except ValueError:
            # A malformed CLAIM_URL (no scheme, say) fails identically on
            # every retry; report it now instead of stalling the download.
            logger.exception("claim request failed")
            return 502, ""

        if status in (200, 204):
            return 200, ""
        if status == 429:
            return 429, retry_after or "3600"
        if status == 403:
            return 403, ""
        if status in _CLAIM_RETRYABLE_STATUSES and attempt + 1 < attempts:
            logger.info(
                "claim returned %s (attempt %s of %s); retrying",
                status, attempt + 1, attempts,
            )
            time.sleep(CLAIM_RETRY_DELAYS[attempt])
            continue
        logger.error("claim returned %s", status)
        return 502, ""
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


def _summarise_detail(text: str) -> str:
    """One clean line for logs: an HTML error page's <title>, or its text
    with markup and line breaks removed, truncated.

    Drime answers a wrong-account download with a full HTML error page.
    Logging the raw body turned every expected account probe into a
    multi-line WARNING that looked like a server failure -- and the same
    blob rode along in the exception detail into the failure log. The
    title ("Forbidden", "Not Found", ...) says everything the log needs.
    """
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if title:
        text = title.group(1)
    text = re.sub(r"<[^>]+>", " ", text)
    text = " ".join(text.split())
    return text[:160]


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
    """Fetch a file from whichever configured Drime account owns it.

    A signed link carries only the file hash, and each account answers only
    for its own files: the wrong account's key comes back 401/403 (not its
    file) or 404. Those two answers -- and only those -- retry with the
    next account's key. Every other failure (outage, range error, HTML
    error page) is authoritative and raised as before.
    """
    # Slot order is this host's own numbering: 1 is DRIME_API_KEY
    # (secondary school BOOKS), 2 is DRIME2_API_KEY (troy website) -- the
    # reverse of the backend's numbering, which is exactly why the log
    # names the account instead of trusting the reader to know. The slot
    # number survives filtering, so "account 2" always means the second
    # configured slot even when the first key is empty. Identical keys
    # pasted into both slots are tried once, as before.
    attempts: list[tuple[int, str, str]] = []
    seen_keys: set[str] = set()
    for number, label, api_key, _root_id in config.account_slots():
        if api_key and api_key not in seen_keys:
            seen_keys.add(api_key)
            attempts.append((number, label, api_key))
    if not attempts:
        raise UpstreamError("Drime is not configured on this host", 503)
    for position, (number, label, api_key) in enumerate(attempts):
        try:
            upstream = _open_drime_with_key(config, api_key, file_id, range_header)
        except UpstreamError as exc:
            if exc.upstream_status not in (401, 403, 404) or position == len(attempts) - 1:
                raise
            logger.info(
                "Drime account %d (%s) does not hold %s (HTTP %s); trying the next account",
                number, label, file_id, exc.upstream_status,
            )
            continue
        logger.info("serving %s via Drime account %d (%s)", file_id, number, label)
        return upstream
    raise UpstreamError("Drime is not configured on this host", 503)  # unreachable


STARTUP_CHECK_TIMEOUT = 8  # seconds; boot must stay well under gunicorn's worker timeout
_FOLDER_MIME = "application/vnd.google-apps.folder"  # mirrors the backend's listing test


def _is_folder_entry(entry: dict) -> bool:
    """Same folder test the backend listing uses, so the startup check
    counts the same folders the library maps sections from."""
    return (
        entry.get("is_folder") is True
        or entry.get("isFolder") is True
        or str(entry.get("type", entry.get("file_type", ""))).casefold() in {"folder", "directory"}
        or (entry.get("mime") or entry.get("mimeType") or entry.get("mime_type")) == _FOLDER_MIME
    )


def _listing_entries_meta(payload: object) -> tuple[list[dict], dict]:
    """Entries plus pagination meta from a Drime listing payload,
    tolerating the shapes the backend's listing accepts (bare list, or
    entries under data/entries/files, possibly nested). Anything else
    is a failure the caller reports -- a health check must not guess."""
    data = payload
    meta: dict = {}
    for _ in range(3):
        if isinstance(data, list):
            return [row for row in data if isinstance(row, dict)], meta
        if not isinstance(data, dict):
            break
        if isinstance(data.get("meta"), dict):
            meta = data["meta"]
        data = data.get("data", data.get("entries", data.get("files", [])))
    raise ValueError("Drime API response did not contain a file list")


def _listing_entries(payload: object) -> list[dict]:
    entries, _meta = _listing_entries_meta(payload)
    return entries


def _probe_drime_root(config: Config, api_key: str, root_id: str) -> list[str]:
    """Folder names at one Drime account's root, through the same listing
    endpoint the backend walks. Raises on any transport, HTTP or parse
    failure; the caller turns that into one log line."""
    query = urllib.parse.urlencode({
        "folderId": root_id,
        "workspaceId": config.drime_workspace_id,
        "perPage": 100,
        "page": 1,
    })
    request = urllib.request.Request(
        f"{config.drime_api_base}/drive/file-entries?{query}",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": BROWSER_UA,
        },
    )
    raw = open_upstream(request, STARTUP_CHECK_TIMEOUT)
    try:
        body = raw.read() or b""
    finally:
        raw.close()
    payload = json.loads(body.decode("utf-8", "replace"))
    return sorted({
        name
        for entry in _listing_entries(payload)
        if _is_folder_entry(entry)
        for name in [str(entry.get("name") or "").strip()]
        if name
    })


def check_drime_accounts(config: Config) -> None:
    """Log, per Drime account, whether its root lists -- at startup only.

    The backend reports the same fact in its boot log, but on hosts
    whose service logs the operator cannot see (Koyeb's free tier) that
    report might as well not exist. This console is always visible, so
    the panel checks both accounts itself on every (re)start: key
    configured or not, root reachable or not, and the folder names it
    found. Never raises and never logs a key: a failed check is one
    WARNING line, not a boot failure.
    """
    for number, label, api_key, root_id in config.account_slots():
        prefix = f"Drime check: account {number} ({label})"
        if not api_key:
            logger.warning(
                "%s NOT CONFIGURED (no API key); files from this account cannot be served",
                prefix,
            )
            continue
        try:
            folders = _probe_drime_root(config, api_key, root_id)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = _summarise_detail((exc.read() or b"").decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001 - reporting must not mask the failure
                detail = ""
            finally:
                exc.close()
            logger.warning("%s FAILED -- HTTP %s %s", prefix, exc.code, detail or "(no body)")
            continue
        except (urllib.error.URLError, OSError, ValueError) as exc:
            logger.warning(
                "%s FAILED -- %s",
                prefix, _summarise_detail(str(exc)) or type(exc).__name__,
            )
            continue
        names = ", ".join(folders[:12]) or "(none)"
        if len(folders) > 12:
            names += ", ..."
        logger.info("%s OK -- root %s lists %d folders: %s", prefix, root_id, len(folders), names)


# --- library snapshot ---------------------------------------------------------
# The panel is the beefy host (gigabytes of RAM/disk, always on), so it --
# not the tiny backend instance -- does the recursive Drime scans. It
# persists one JSON snapshot (raw entry fields with folder paths, tagged
# with the *backend's* account ids) and serves it to the backend over an
# authenticated endpoint; the backend maps it to shelves with its usual
# logic. Freshness: rebuilt at most every library_ttl_seconds; stale
# copies are served while a rebuild runs, and a copy on disk survives
# panel restarts.

_LIBRARY_FEED_MESSAGE = b"panel-library-feed-v1"
_LIBRARY_SCAN_TIMEOUT = 30.0
_LIBRARY_MAX_ENTRIES = 100_000  # sanity cap: a runaway walk must fail, not OOM
_SNAPSHOT_FIELDS = (
    "hash", "file_hash", "download_hash",
    "name", "file_name", "display_name", "original_name",
    "extension", "mime", "mimeType", "mime_type", "file_size",
    # Listing integrity/window recovery needs timestamps during the scan;
    # keeping them in the snapshot also enables future delta scans.
    "created_at",
)

_snapshot_lock = threading.Lock()
_snapshot_ram: dict | None = None
_snapshot_building = False


class LibrarySnapshotError(RuntimeError):
    """No snapshot could be built or loaded; the backend falls back to
    walking Drime itself."""


def library_feed_token(secret: str) -> str:
    """Bearer token for the library feed endpoint, derived from the shared
    signing secret so no second secret has to be configured anywhere.
    Rotating STREAM_DL_SECRET/DOWNLOAD_SIGNING_SECRET rotates this too,
    and the two sides match exactly when the signing secrets match."""
    return hmac.new(secret.encode(), _LIBRARY_FEED_MESSAGE, hashlib.sha256).hexdigest()


def verify_library_token(secret: str, provided: str) -> bool:
    return bool(secret and provided) and hmac.compare_digest(library_feed_token(secret), provided)


def _entry_key(entry: dict) -> str | None:
    """Stable identity for dedupe across listing pages and passes."""
    for field in ("id", "hash", "file_hash", "download_hash"):
        value = entry.get(field)
        if value is not None and str(value) != "":
            return f"{field}={value}"
    return None


def _fetch_listing_page(
    config: Config, api_key: str, folder_id: str, page: int, extra: dict | None = None
) -> tuple[list[dict], dict]:
    """One file-entries page: (entries, pagination meta)."""
    params = {
        "folderId": folder_id,
        "workspaceId": config.drime_workspace_id,
        "perPage": 100,
        "page": page,
    }
    if extra:
        params.update(extra)
    query = urllib.parse.urlencode(params)
    request = urllib.request.Request(
        f"{config.drime_api_base}/drive/file-entries?{query}",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": BROWSER_UA,
        },
    )
    raw = open_upstream(request, _LIBRARY_SCAN_TIMEOUT)
    try:
        body = raw.read() or b""
    finally:
        raw.close()
    return _listing_entries_meta(json.loads(body.decode("utf-8", "replace")))


def _list_children_direction(
    config: Config, api_key: str, folder_id: str, order_dir: str | None
) -> tuple[list[dict], bool]:
    """One ordered pass over a folder: (unique entries, hit_wall).

    Mirrors the backend's listing, including Drime's paging wall
    (verified against the raw API): perPage is clamped to 100
    server-side, only the first 25 pages return distinct entries, and
    last_page/total fabricate values past the wall. A pass therefore
    also stops at the first page yielding no new entry ids and
    reports the wall; a short page is the honest end of a folder.
    Entries whose parent_id names another folder are skipped (and
    counted into one warning) rather than filed under the wrong path.
    """
    entries: list[dict] = []
    seen: set[str] = set()
    foreign = 0

    def _finish(result: list[dict], wall: bool) -> tuple[list[dict], bool]:
        if foreign:
            logger.warning(
                "library scan: folder %s skipped %d entries belonging to another folder",
                folder_id, foreign,
            )
        return result, wall

    for page in range(1, 10_001):
        extra = {"orderBy": "name", "orderDir": order_dir} if order_dir is not None else None
        page_entries, meta = _fetch_listing_page(config, api_key, folder_id, page, extra)
        fresh: list[dict] = []
        for entry in page_entries:
            parent_id = entry.get("parent_id")
            if parent_id is not None and str(parent_id) != str(folder_id):
                foreign += 1
                continue
            key = _entry_key(entry)
            if key is None or key not in seen:
                if key is not None:
                    seen.add(key)
                fresh.append(entry)
        entries.extend(fresh)
        if page_entries and not fresh:
            return _finish(entries, True)  # repeat page: Drime's paging wall
        if len(page_entries) < 100:
            return _finish(entries, False)  # short page: honest end of the folder
        last_page = meta.get("last_page") or meta.get("lastPage")
        if last_page is not None and page >= int(last_page):
            return _finish(entries, False)
    raise LibrarySnapshotError("Drime listing did not terminate while paging one folder")


def _unique_entry_count(entries: list[dict]) -> int:
    return len({key for entry in entries if (key := _entry_key(entry)) is not None})


def _fetch_folder_count(config: Config, api_key: str, folder_id: str) -> int | None:
    """Direct-children total from Drime's count endpoint, or None.

    Verification only: any failure returns None and the listing
    proceeds unverified. The count turns "the pages stopped" into
    arithmetic -- listed N of M -- so a truncated folder is
    recognised instead of silently believed.
    """
    query = urllib.parse.urlencode({"workspaceId": config.drime_workspace_id})
    request = urllib.request.Request(
        f"{config.drime_api_base}/folders/{folder_id}/count?{query}",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": BROWSER_UA,
        },
    )
    try:
        raw = open_upstream(request, _LIBRARY_SCAN_TIMEOUT)
        try:
            body = raw.read() or b""
        finally:
            raw.close()
        payload = json.loads(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 -- verification only; unverified beats failed
        logger.warning(
            "library scan: folder count unavailable for %s (%s); listing unverified",
            folder_id, type(exc).__name__,
        )
        return None
    count = payload.get("count") if isinstance(payload, dict) else None
    if count is None and isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        count = payload["data"].get("count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        logger.warning(
            "library scan: folder count unavailable for %s; listing unverified", folder_id
        )
        return None
    return count


def _created_at_filter(lower_bound: str) -> str:
    """Structured created_at filter in the web client's wire encoding:
    compact JSON -> base64 -> percent-encoded; the HTTP layer encodes
    the result once more, matching the reference client's requests."""
    payload = json.dumps(
        [{"key": "created_at", "operator": ">=", "value": lower_bound}],
        separators=(",", ":"),
    )
    return urllib.parse.quote(base64.b64encode(payload.encode()).decode(), safe="")


_WINDOW_PAGES = 20  # entries per window stay well under Drime's 2,500 paging wall


def _windowed_recovery(
    config: Config, api_key: str, folder_id: str,
    entries: list[dict], expected: int | None,
) -> tuple[list[dict], str]:
    """Recover a walled folder by created_at windows: (entries, status).

    Mirrors the backend's recovery (adapted from the ZaFar WhatsApp
    bot's production vault walk): order by created_at, page a window
    of _WINDOW_PAGES, restart from page 1 with created_at >= the
    newest timestamp seen. Each window is a fresh first-2,500, so
    any folder size lists completely. Rows are integrity-checked
    (created_at >= bound, parent folder matches, entry
    identifiable); any violation abandons the recovery untouched
    ("abandoned") so the descending fallback still applies.
    """
    by_key: dict[str, dict] = {}
    keyless: list[dict] = []
    for entry in entries:
        key = _entry_key(entry)
        if key is None:
            keyless.append(entry)
        else:
            by_key[key] = entry
    stamps = [e["created_at"] for e in by_key.values() if isinstance(e.get("created_at"), str)]
    if not stamps or len(stamps) != len(by_key):
        return entries, "abandoned"

    def _merged() -> list[dict]:
        return [*by_key.values(), *keyless]

    lower = max(stamps)
    while True:
        window_start = len(by_key)
        window_lower = lower
        max_ts = lower
        drained = False
        for page in range(1, _WINDOW_PAGES + 1):
            rows, _meta = _fetch_listing_page(config, api_key, folder_id, page, {
                "orderBy": "created_at",
                "orderDir": "asc",
                "pageId": folder_id,
                "filters": _created_at_filter(lower),
            })
            if not rows:
                drained = True
                break
            fresh_any = False
            for row in rows:
                stamp = row.get("created_at")
                if not isinstance(stamp, str) or stamp < lower:
                    return entries, "abandoned"
                parent_id = row.get("parent_id")
                if parent_id is not None and str(parent_id) != str(folder_id):
                    return entries, "abandoned"
                key = _entry_key(row)
                if key is None:
                    return entries, "abandoned"
                if stamp > max_ts:
                    max_ts = stamp
                if key not in by_key:
                    by_key[key] = row
                    fresh_any = True
            if expected is not None and len(by_key) == expected:
                return _merged(), "complete"
            if not fresh_any:
                break  # wall inside this window: rotate below
            if len(rows) < 100:
                drained = True
                break
        if drained:
            complete = expected is None or len(by_key) == expected
            return _merged(), "complete" if complete else "incomplete"
        if len(by_key) == window_start and max_ts == window_lower:
            return _merged(), "incomplete"  # stalled on one shared timestamp
        lower = max_ts


def _descending_union(
    config: Config, api_key: str, folder_id: str, entries: list[dict]
) -> list[dict]:
    """Second ordering (name descending) unioned by entry id -- the
    pre-window wall recovery, kept as fallback when created_at
    windows are unusable. Ceiling 5,000 per folder."""
    known = {key for entry in entries if (key := _entry_key(entry)) is not None}
    recovered = 0
    desc_wall = False
    try:
        desc_entries, desc_wall = _list_children_direction(config, api_key, folder_id, "desc")
    except Exception as exc:  # noqa: BLE001 -- undocumented params; result so far stands
        logger.warning(
            "library scan: descending listing pass unavailable for folder %s (%s); "
            "keeping the entries listed so far",
            folder_id, type(exc).__name__,
        )
    else:
        for entry in desc_entries:
            key = _entry_key(entry)
            if key is None or key not in known:
                if key is not None:
                    known.add(key)
                entries.append(entry)
                recovered += 1
    if desc_wall or recovered == 0:
        logger.warning(
            "library scan: folder %s may be truncated at Drime's paging wall "
            "(%d unique entries listed); subdivide the folder in Drime to list it fully",
            folder_id, _unique_entry_count(entries),
        )
    return entries


def _list_children(config: Config, api_key: str, folder_id: str) -> list[dict]:
    """All children of one folder, like the backend's listing --
    count-verified where Drime allows, recovered through created_at
    windows when a folder outgrows the 2,500-entry paging wall, with
    the descending union as final fallback. Anything still short of
    the folder's expected total is logged here with exact numbers --
    this console is where the operator will actually see it.
    """
    entries, hit_wall = _list_children_direction(config, api_key, folder_id, None)
    expected = _fetch_folder_count(config, api_key, folder_id)

    def _incomplete(ents: list[dict]) -> bool:
        # The count endpoint is the arbiter when it answers: a folder whose
        # unique entries already equal the expected total is complete even
        # if paging hit the wall on the way (exactly-2,500-entry folders hit
        # the wall on the repeat page). Recovery — window rotations plus a
        # descending pass — used to run anyway, doubling or tripling the
        # requests for folders that needed none of it.
        if expected is not None:
            return _unique_entry_count(ents) != expected
        return hit_wall

    if _incomplete(entries):
        logger.info(
            "library scan: folder %s listing incomplete (%d of %s entries); "
            "recovering via created_at windows",
            folder_id, _unique_entry_count(entries),
            expected if expected is not None else "unknown",
        )
        before = _unique_entry_count(entries)
        try:
            entries, status = _windowed_recovery(config, api_key, folder_id, entries, expected)
        except Exception as exc:  # noqa: BLE001 -- recovery must never lose the plain result
            logger.warning(
                "library scan: created_at window recovery unavailable for folder %s (%s)",
                folder_id, type(exc).__name__,
            )
            status = "abandoned"
        if status == "complete":
            logger.info(
                "library scan: folder %s completed via created_at windows (+%d entries)",
                folder_id, _unique_entry_count(entries) - before,
            )
        elif _incomplete(entries):
            if status == "abandoned":
                logger.warning(
                    "library scan: created_at windows unusable for folder %s; "
                    "falling back to the descending pass",
                    folder_id,
                )
            entries = _descending_union(config, api_key, folder_id, entries)
    if expected is not None and _unique_entry_count(entries) != expected:
        logger.warning(
            "library scan: folder %s listing incomplete: %d of %d entries listed; "
            "subdivide the folder in Drime to list it fully",
            folder_id, _unique_entry_count(entries), expected,
        )
    return entries


# Document types the website shelves carry (PDF/Word/PowerPoint/Excel/
# text). Mirrors drime_service.DOCUMENT_MIME_TYPES on the backend --
# keep the two in sync; this counter predicts shelf drops.
_DOCUMENT_MIME_TYPES = frozenset({
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/rtf",
    "text/plain",
})

_DOCUMENT_EXTENSIONS = frozenset({
    "pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx",
    "odt", "ods", "odp", "rtf", "txt",
})


def _entry_is_document(entry: dict, name: str) -> bool:
    """Would the backend shelve this entry?

    Mirrors the backend normaliser + shelf filter: mime fields first
    (generic octet-stream falls through to the filename guess), the
    guess second, then a document extension.
    """
    mime = entry.get("mime") or entry.get("mimeType") or entry.get("mime_type")
    if not mime or mime == "application/octet-stream":
        mime = mimetypes.guess_type(name)[0] if name else None
    if not mime:
        ext = str(entry.get("extension") or "").lower().lstrip(".")
        if not ext and "." in name:
            ext = name.rsplit(".", 1)[-1].lower()
        mime = "application/pdf" if ext == "pdf" else None
    if mime:
        return mime.split(";")[0].strip().lower() in _DOCUMENT_MIME_TYPES
    # Unresolved mime: the extension decides (backend parity -- a
    # resolved non-document mime above wins over a misleading name).
    ext = str(entry.get("extension") or "").lower().lstrip(".")
    if not ext and "." in name:
        ext = name.rsplit(".", 1)[-1].lower()
    return ext in _DOCUMENT_EXTENSIONS


def _scan_account(
    config: Config, api_key: str, root_id: str, backend_account_id: str
) -> list[dict]:
    """Every file under one account's root, recursively, as snapshot items:
    the raw entry fields the backend's normaliser needs, the folder path
    from the root, and the backend's account id for the file.

    Folder listings run on a small thread pool: the walk is hundreds of
    sequential Drime requests otherwise, and a scan that takes most of an
    hour with nothing in the console looks exactly like a hang. Four
    workers listings at once keeps the request rate modest while cutting
    wall time roughly fourfold; classification and counting stay on the
    main thread, so results (and the diagnostics) are identical.
    """
    items: list[dict] = []
    # Shelf-exclusion diagnostics: the website drops entries with no
    # download hash or no name (its normaliser requires both), files
    # sitting directly in the root belong to no shelf, and duplicate
    # hashes collapse to one listing. Counting them here puts the
    # panel-total vs website-total gap on the console in numbers
    # instead of leaving it to be guessed at.
    no_hash = 0
    no_name = 0
    root_level = 0
    duplicate_hash = 0
    non_document = 0
    folder_counts: dict[str, int] = {}
    seen_hashes: set[str] = set()
    visited: set[str] = set()
    folders_done = 0
    started = time.monotonic()
    logger.info(
        "library scan: account %s scan started (root %s)",
        backend_account_id, root_id,
    )

    def _process(path: tuple[str, ...], entries: list[dict]) -> list[tuple[str, tuple[str, ...]]]:
        nonlocal no_hash, no_name, root_level, duplicate_hash, non_document, folders_done
        subfolders: list[tuple[str, tuple[str, ...]]] = []
        for entry in entries:
            name = str(entry.get("name") or entry.get("file_name") or "").strip()
            if _is_folder_entry(entry):
                child_id = entry.get("id")
                if name and child_id is not None:
                    subfolders.append((str(child_id), (*path, name)))
                continue
            if len(items) >= _LIBRARY_MAX_ENTRIES:
                raise LibrarySnapshotError("library scan exceeded the entry cap")
            file_hash = entry.get("hash") or entry.get("file_hash") or entry.get("download_hash")
            if not file_hash:
                no_hash += 1
            elif file_hash in seen_hashes:
                duplicate_hash += 1
            else:
                seen_hashes.add(file_hash)
            if not any(str(entry.get(f) or "").strip()
                       for f in ("display_name", "original_name", "name", "file_name")):
                no_name += 1
            if not path:
                root_level += 1
            if not _entry_is_document(entry, name):
                non_document += 1
            top_folder = path[0] if path else "(root)"
            folder_counts[top_folder] = folder_counts.get(top_folder, 0) + 1
            items.append({
                "account_id": backend_account_id,
                "path": list(path),
                "entry": {field: entry[field] for field in _SNAPSHOT_FIELDS if field in entry},
            })
        folders_done += 1
        if folders_done % 10 == 0:
            logger.info(
                "library scan: account %s progress: %d folders, %d files, %.0fs elapsed",
                backend_account_id, folders_done, len(items),
                time.monotonic() - started,
            )
        return subfolders

    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="library-scan") as pool:
        pending: dict = {}

        def _submit(folder_id: str, path: tuple[str, ...]) -> None:
            if folder_id in visited:
                return
            visited.add(folder_id)
            future = pool.submit(_list_children, config, api_key, folder_id)
            pending[future] = (folder_id, path)

        try:
            _submit(str(root_id), ())
            while pending:
                done, _not_done = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    _folder_id, path = pending.pop(future)
                    # A failed listing fails the account scan, exactly as
                    # the sequential walk did; in-flight listings are
                    # cancelled rather than awaited.
                    for child_id, child_path in _process(path, future.result()):
                        _submit(child_id, child_path)
        except BaseException:
            for future in pending:
                future.cancel()
            raise
    logger.info(
        "library snapshot: account %s scan diagnostics: %d entries "
        "(no-hash=%d no-name=%d root-level=%d duplicate-hash=%d non-document=%d) in %.1fs",
        backend_account_id, len(items), no_hash, no_name, root_level, duplicate_hash,
        non_document, time.monotonic() - started,
    )
    # Per-top-folder counts partition the panel-vs-website gap folder by
    # folder: the website shelves are exactly these folders, filtered to
    # PDFs, so each line here should reconcile against a shelf count.
    for folder_name in sorted(folder_counts):
        logger.info(
            "library scan: account %s folder %r: %d entries",
            backend_account_id, folder_name, folder_counts[folder_name],
        )
    return items


def _build_library_snapshot(config: Config) -> dict:
    """One full scan of both accounts. A failed account is recorded and
    skipped -- the snapshot then says so explicitly (accounts_failed)
    instead of pretending its shelf is empty."""
    entries: list[dict] = []
    failed: list[str] = []
    ok: list[str] = []
    for number, label, api_key, root_id in config.account_slots():
        # Snapshot items carry the backend's account ids (panel slot 1 is
        # BOOKS = backend "drime2"; slot 2 is troy website = "drime").
        backend_id = "drime2" if number == 1 else "drime"
        if not api_key:
            continue
        try:
            scanned = _scan_account(config, api_key, root_id, backend_id)
        except Exception as exc:  # noqa: BLE001 - one bad account must not sink the snapshot
            failed.append(backend_id)
            logger.warning(
                "library snapshot: account %d (%s) scan failed: %s",
                number, label, _summarise_detail(str(exc)) or type(exc).__name__,
            )
            continue
        ok.append(backend_id)
        entries.extend(scanned)
        logger.info(
            "library snapshot: account %d (%s) scanned %d files",
            number, label, len(scanned),
        )
    if not ok:
        raise LibrarySnapshotError("no Drime account could be scanned")
    return {
        "generated_at": int(time.time()),
        "accounts_ok": ok,
        "accounts_failed": failed,
        "entries": entries,
    }


def _snapshot_disk_path(config: Config) -> str:
    return os.path.join(config.cache_dir, "library-snapshot.json")


def _load_snapshot_disk(config: Config) -> dict | None:
    try:
        with open(_snapshot_disk_path(config), encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        return None
    return payload


def _store_snapshot(config: Config, snapshot: dict) -> None:
    global _snapshot_ram
    tmp_path = _snapshot_disk_path(config) + ".tmp"
    try:
        os.makedirs(config.cache_dir, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle)
        os.replace(tmp_path, _snapshot_disk_path(config))
    except OSError as exc:
        logger.warning(
            "library snapshot: could not persist to disk: %s", _summarise_detail(str(exc))
        )
    with _snapshot_lock:
        _snapshot_ram = snapshot


def _snapshot_fresh(config: Config, snapshot: dict | None) -> bool:
    if not snapshot:
        return False
    generated_at = snapshot.get("generated_at") or 0
    return (time.time() - generated_at) < max(config.library_ttl_seconds, 0)


def _rebuild_snapshot(config: Config) -> None:
    global _snapshot_building
    try:
        snapshot = _build_library_snapshot(config)
        _store_snapshot(config, snapshot)
        logger.info(
            "library snapshot rebuilt: %d entries (accounts ok=%s failed=%s)",
            len(snapshot["entries"]),
            ",".join(snapshot["accounts_ok"]) or "-",
            ",".join(snapshot["accounts_failed"]) or "-",
        )
    except Exception as exc:  # noqa: BLE001 - logged; stale copies keep serving
        logger.error(
            "library snapshot rebuild failed: %s",
            _summarise_detail(str(exc)) or type(exc).__name__,
        )
    finally:
        with _snapshot_lock:
            _snapshot_building = False


def _kick_snapshot_rebuild(config: Config) -> None:
    global _snapshot_building
    with _snapshot_lock:
        if _snapshot_building:
            return
        _snapshot_building = True
    threading.Thread(target=_rebuild_snapshot, args=(config,), daemon=True).start()


def get_library_snapshot(config: Config, force: bool = False) -> dict:
    """The current snapshot, building or refreshing as needed.

    Fresh copy -> returned as-is. Stale copy -> returned immediately
    while one background rebuild runs (stale-while-revalidate). No copy
    anywhere -> built synchronously (the first ever request; boot-time
    pre-build normally makes this unreachable). Raises
    LibrarySnapshotError when nothing can be served.
    """
    global _snapshot_ram
    with _snapshot_lock:
        ram = _snapshot_ram
    if force:
        snapshot = _build_library_snapshot(config)
        _store_snapshot(config, snapshot)
        return snapshot
    if _snapshot_fresh(config, ram):
        return ram
    disk = _load_snapshot_disk(config)
    if _snapshot_fresh(config, disk):
        with _snapshot_lock:
            _snapshot_ram = disk
        return disk
    stale = ram or disk
    if stale is not None:
        _kick_snapshot_rebuild(config)
        return stale
    snapshot = _build_library_snapshot(config)
    _store_snapshot(config, snapshot)
    return snapshot


def warm_library_snapshot(config: Config) -> None:
    """Boot-time pre-build: kick a background rebuild when no fresh
    snapshot exists, so the backend's first feed fetch is already warm."""
    try:
        with _snapshot_lock:
            ram = _snapshot_ram
        if _snapshot_fresh(config, ram):
            return
        if _snapshot_fresh(config, _load_snapshot_disk(config)):
            return
        _kick_snapshot_rebuild(config)
    except Exception as exc:  # noqa: BLE001 - warming must never break boot
        logger.warning("library snapshot warm-up failed: %s", type(exc).__name__)


def _open_drime_with_key(config: Config, api_key: str, file_id: str,
                         range_header: str | None) -> Upstream:

    # This must look like a browser request, because that is what the code that
    # already works against Drime sends. Python's default User-Agent
    # ("Python-urllib/3.x") is refused by this class of endpoint, and the refusal
    # arrives as a 403 that says nothing about the key.
    headers = {
        "Authorization": f"Bearer {api_key}",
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
        for key in config.drime_api_keys():
            detail = _redact(detail, key)
        detail = _summarise_detail(detail)
        if exc.code in (401, 403, 404):
            # Expected while probing accounts: this key does not hold the
            # file and open_drime tries the next one. Debug, not warning --
            # a warning here made every successful cross-account download
            # look like a server failure in the console. When the *last*
            # account also fails, handle_download's failure line is the
            # single WARNING an operator sees.
            logger.debug("Drime answered %s for %s: %s", exc.code, file_id, detail or "(no body)")
        else:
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
        summary = _summarise_detail(str(exc))
        logger.warning("Drime unreachable for %s: %s", file_id, summary)
        raise UpstreamError("Could not reach Drime", 502, None, summary) from exc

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



# --- disk cache -----------------------------------------------------------------
# Hot Drime files live on this host's disk (a few GB of the panel's 20 GB)
# after their first full download, so repeat downloads -- and resumed
# ranges -- are served locally instead of re-streaming from Drime through
# this process every time. Only complete, full-file 200 streams are stored:
# a partial or aborted transfer is discarded, never served half-written.


def _cache_path(config: Config, file_id: str) -> str | None:
    """Cache file for a Drime id, or None when caching can't apply to it."""
    if not config.cache_dir or config.cache_max_bytes <= 0:
        return None
    safe = "".join(ch for ch in file_id if ch.isalnum() or ch in "-_")
    if not safe or safe != file_id:
        return None  # odd ids are served upstream, never guessed at on disk
    return os.path.join(config.cache_dir, safe)


def _cache_stats(config: Config) -> tuple[int, int]:
    """(files, bytes) currently in the cache dir; (0, 0) when unavailable."""
    if not config.cache_dir:
        return 0, 0
    files = total = 0
    try:
        names = os.listdir(config.cache_dir)
    except OSError:
        return 0, 0
    for name in names:
        if ".part-" in name:
            continue
        path = os.path.join(config.cache_dir, name)
        try:
            if os.path.isfile(path):
                files += 1
                total += os.path.getsize(path)
        except OSError:
            continue
    return files, total


def _evict_cache(config: Config, keep_path: str) -> None:
    """Drop oldest cached files until the dir fits cache_max_bytes."""
    try:
        entries = []
        for name in os.listdir(config.cache_dir):
            if ".part-" in name:
                continue
            path = os.path.join(config.cache_dir, name)
            try:
                entries.append((os.path.getmtime(path), os.path.getsize(path), path))
            except OSError:
                continue
    except OSError:
        return
    total = sum(size for _mtime, size, _path in entries)
    for _mtime, size, path in sorted(entries):
        if total <= config.cache_max_bytes:
            break
        if path == keep_path:
            continue
        try:
            os.unlink(path)
            total -= size
        except OSError:
            continue


def _unlink_quietly(path) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _range_is_full_start(range_header: str | None) -> bool:
    """True when this request starts at byte 0 and wants the whole file."""
    if not range_header:
        return True
    return range_header.strip() in ("bytes=0-", "bytes=0")


def _claim_failure(status: int, retry_after: str, config: Config, origin: str | None) -> Reply:
    """The claim-refusal replies, shared by the upstream and cache paths."""
    if status == 429:
        # The student must be told when to come back, not that something broke.
        return _error(429, "Daily download limit reached", config, origin,
                      {"Retry-After": retry_after} if retry_after else None)
    if status == 403:
        return _error(403, "This download link is no longer valid", config, origin)
    if status == 503:
        return _error(503, "Download service is not configured", config, origin)
    return _error(502, "The download could not be started. Please try again.", config, origin)


def _serve_cached(path, config, name, origin, range_header, ticket):
    """Serve a cached file: claim first, then the requested slice.

    Returns None when there is nothing usable on disk, so the caller falls
    through to the upstream path. An unsatisfiable range is a 416 answered
    before claiming, exactly like the upstream path.
    """
    try:
        total = os.path.getsize(path)
        handle = open(path, "rb")  # eager: an eviction elsewhere can't orphan the stream
    except OSError:
        return None
    if total <= 0:
        handle.close()
        return None
    byte_range, status = parse_range(range_header, total)
    if status == 416:
        handle.close()
        return _error(416, "Range not satisfiable", config, origin)
    # Same rule as the upstream path: no readable byte, no claim. An empty
    # read here means a corrupt/truncated cache entry, so fall through to
    # Drime instead of charging for a file that cannot be served.
    handle.seek(byte_range.start if byte_range else 0)
    if not handle.read(1):
        handle.close()
        return None
    claim_status, retry_after = claim(config.claim_url, ticket)
    if claim_status != 200:
        handle.close()
        return _claim_failure(claim_status, retry_after, config, origin)
    try:
        os.utime(path, None)  # LRU: a hit makes this file the newest
    except OSError:
        pass
    start = byte_range.start if byte_range else 0
    end = byte_range.end if byte_range else total - 1
    headers = base_headers(origin, config)
    headers["Content-Disposition"] = content_disposition(name, os.path.basename(path))
    headers["Accept-Ranges"] = "bytes"
    headers["Content-Type"] = mimetypes.guess_type(name)[0] or "application/pdf"
    headers["Content-Length"] = str(end - start + 1)
    if byte_range:
        headers["Content-Range"] = byte_range.header(total)

    def body():
        remaining = end - start + 1
        try:
            handle.seek(start)
            while remaining > 0:
                chunk = handle.read(min(CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
        finally:
            handle.close()

    logger.info("served %s from cache status=%s bytes=%s", name, status, end - start + 1)
    return Reply(status, headers, stream=body())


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
    # Non-navigable by construction: a browser landing here via a blind
    # navigation (window.open / a.click) saves a small error file instead
    # of rendering JSON in a new tab. Fetch-based clients ignore the
    # disposition and read the same JSON body.
    headers["Content-Disposition"] = 'attachment; filename="download-error.json"'
    headers.update(extra or {})
    return Reply(status, headers, json.dumps({"detail": message}).encode())


# --- the route ------------------------------------------------------------------


def handle_download(query: dict[str, list[str]], headers: dict[str, str], range_header: str | None,
                    file_id: str, config: Config) -> Reply:
    """The whole contract for one download, with no web framework in the way."""
    origin = headers.get("origin")

    def param(name: str) -> str:
        return (query.get(name) or [""])[0]

    expiry, signature, ticket = param("exp"), param("sig"), param("ticket")
    name = param("name") or f"{file_id}.pdf"

    if len(file_id) > MAX_FILE_ID:
        return _error(404, "Not found", config, origin)
    if not ticket or not signature or not expiry:
        return _error(403, "Missing or invalid signature", config, origin)
    # Signature before anything else: a bad link costs nothing and reveals nothing.
    if not verify_signature(config.secret, file_id, expiry, signature, ticket):
        logger.warning("invalid signature for %s", file_id)
        return _error(403, "Invalid signature", config, origin)
    if is_expired(expiry):
        return _error(403, "Link expired - request a fresh one", config, origin)
    if not well_formed_range(range_header):
        # A malformed Range is the client's bug, answered 416 before Drime is
        # fetched or an allowance is spent — never forwarded upstream to fail
        # there as an unexplained 502.
        return _error(416, "Range not satisfiable", config, origin)

    cache_path = _cache_path(config, file_id)
    if cache_path is not None:
        cached = _serve_cached(cache_path, config, name, origin, range_header, ticket)
        if cached is not None:
            return cached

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

    # Read the first body byte BEFORE claiming. Claiming on headers alone
    # spent the student's allowance even when the very first read failed
    # (upstream reset, empty body): nothing was delivered, so nothing may be
    # charged (docs/LIMITS.md). The buffered chunk is replayed into the body
    # stream below, and a refused claim still closes the upstream unread
    # beyond this one chunk.
    iterator = upstream.iter_bytes()
    first_chunk = b""
    try:
        for chunk in iterator:
            if chunk:
                first_chunk = chunk
                break
    except Exception:  # noqa: BLE001 - any first-read failure is unclaimed
        logger.warning("download %s produced no body bytes (first read failed)", file_id, exc_info=True)
        upstream.close()
        return _error(502, "The download could not be started. Please try again.", config, origin)
    if not first_chunk:
        upstream.close()
        return _error(502, "The download could not be started. Please try again.", config, origin)

    status, retry_after = claim(config.claim_url, ticket)
    if status != 200:
        upstream.close()
        return _claim_failure(status, retry_after, config, origin)

    response_headers = base_headers(origin, config)
    response_headers["Content-Disposition"] = content_disposition(name, file_id)
    response_headers["Accept-Ranges"] = "bytes"
    response_headers["Content-Type"] = (
        upstream.headers.get("Content-Type") or mimetypes.guess_type(name)[0] or "application/pdf"
    )
    for header in ("Content-Range", "Content-Length"):
        if upstream.headers.get(header):
            response_headers[header] = upstream.headers[header]

    store = None
    tmp_path = None
    written = 0
    declared_size = 0
    if (
        cache_path is not None
        and upstream.status_code == 200
        and _range_is_full_start(range_header)
    ):
        try:
            declared_size = int(upstream.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            declared_size = 0
        if declared_size <= config.cache_max_bytes:
            try:
                os.makedirs(config.cache_dir, exist_ok=True)
                tmp_path = f"{cache_path}.part-{os.getpid()}-{id(upstream)}"
                store = open(tmp_path, "wb")
            except OSError:
                logger.warning("cache store unavailable for %s", file_id, exc_info=True)
                store = None
                tmp_path = None

    def body():
        nonlocal store, tmp_path, written
        completed = False
        try:
            def _stream():
                yield first_chunk
                yield from iterator

            for chunk in _stream():
                if store is not None:
                    written += len(chunk)
                    if written > config.cache_max_bytes:
                        store.close()
                        store = None
                        _unlink_quietly(tmp_path)
                        tmp_path = None
                    else:
                        store.write(chunk)
                yield chunk
            completed = True
        finally:
            upstream.close()
            if store is not None:
                store.close()
                # `iter_bytes` ending cleanly is not proof of a complete
                # transfer: a premature upstream close is indistinguishable
                # from EOF, so a truncated body would otherwise be promoted to
                # the cache and served — with a truthful-looking Content-Length
                # — to every later student. Compare against the declared size
                # whenever the upstream gave one; when it did not (0), there is
                # nothing to compare and the completed stream is the best we
                # have. An aborted stream (`completed` False) is always
                # discarded.
                if (
                    completed
                    and written > 0
                    and tmp_path
                    and (declared_size == 0 or written == declared_size)
                ):
                    try:
                        os.replace(tmp_path, cache_path)
                        _evict_cache(config, cache_path)
                    except OSError:
                        logger.warning("cache store failed for %s", file_id, exc_info=True)
                        _unlink_quietly(tmp_path)
                elif tmp_path:
                    _unlink_quietly(tmp_path)

    logger.info(
        "served %s from Drime status=%s bytes=%s",
        name, upstream.status_code, response_headers.get("Content-Length", "-"),
    )
    return Reply(upstream.status_code, response_headers, stream=body())
