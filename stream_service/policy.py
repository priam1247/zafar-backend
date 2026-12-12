"""The download contract, free of any web framework.

Both entrypoints use this: `app.py` (ASGI/FastAPI, for a Docker or uvicorn
deploy) and `wsgi.py` (WSGI/gunicorn, for the Flask-style panel egg). Keeping the
decisions here means the two can never drift apart on what an allowance costs.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import quote

logger = logging.getLogger("stream_service")


@dataclass(frozen=True)
class Upstream:
    url: str
    headers: dict[str, str]


class UpstreamError(RuntimeError):
    """Upstream could not serve the file. Carries the status to report."""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class ByteRange:
    """One satisfiable byte range. `end` is inclusive, as HTTP defines it."""

    start: int
    end: int

    def header(self, total: int) -> str:
        return f"bytes {self.start}-{self.end}/{total}"

    def slice_of(self, data: bytes) -> bytes:
        return data[self.start : self.end + 1]


def parse_range(range_header: str | None, total: int) -> tuple[ByteRange | None, int]:
    """Interpret a `Range` header against a known file size.

    Returns `(byte_range, status)`. `byte_range` is None when the whole file
    should be sent; status is 416 when the range cannot be satisfied.

    A suffix range ("bytes=-500", the last 500 bytes) is honoured because that
    is exactly what a client uses to check a download is complete, and getting
    it wrong makes resume look broken to the client.
    """
    if not range_header or total <= 0:
        return None, 200

    spec = range_header.split("=", 1)[-1].split(",", 1)[0].strip()
    first, sep, last = spec.partition("-")
    if not sep:
        return None, 416
    try:
        if not first:
            # Suffix range: the last N bytes.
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


# --- signature -----------------------------------------------------------------


def verify_signature(
    secret: str, source: str, file_id: str, expiry: str, signature: str, ticket: str
) -> bool:
    """Constant-time check of the URL signature, with the ticket inside it.

    The ticket is part of the signed message on purpose: as a separate unsigned
    parameter, deleting it from the URL would skip the allowance claim and
    download for free. The Cloudflare Worker had exactly that bug.
    """
    if not secret or not signature:
        return False
    message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
    expected = (
        base64.urlsafe_b64encode(hmac.new(secret.encode(), message, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    return hmac.compare_digest(expected, signature)


def is_expired(expiry: str, now: float | None = None) -> bool:
    try:
        expiry_seconds = int(expiry)
    except (TypeError, ValueError):
        return True
    return (now if now is not None else time.time()) > expiry_seconds


# --- allowance -----------------------------------------------------------------


def claim(claim_url: str, ticket: str, timeout: str | float = 10) -> tuple[int, str]:
    """Spend the allowance for this ticket. Returns (status, retry_after).

    200 means proceed. 429 means the daily allowance is gone and the caller must
    pass that through with the API's own Retry-After -- answering 502 there would
    tell a student to "try again" when trying again cannot work until midnight.
    """
    if not claim_url:
        logger.error("CLAIM_URL is not configured; refusing to serve uncharged bytes")
        return 503, ""
    request = urllib.request.Request(
        f"{claim_url.rstrip('/')}/drive/claim/{quote(ticket, safe='')}",
        data=b"",
        method="POST",
        headers={"Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=float(timeout)) as response:
            status = response.status
            retry_after = response.headers.get("Retry-After", "")
    except urllib.error.HTTPError as exc:
        # 4xx/5xx arrive as exceptions; the status is what the caller decides on.
        status = exc.code
        retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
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


# --- upstream ------------------------------------------------------------------


def resolve_upstream(source: str, file_id: str, env: dict[str, str]) -> Upstream:
    if env.get("fixture_dir"):
        raise UpstreamError("fixtures are served locally", 500)

    if source == "drime":
        if not env.get("drime_api_key"):
            raise UpstreamError("Drime is not configured on this host", 503)
        return Upstream(
            url=f"{env['drime_api_base']}/file-entries/download/{quote(file_id, safe='')}",
            headers={
                "Authorization": f"Bearer {env['drime_api_key']}",
                "Accept": "application/octet-stream, application/pdf, */*",
            },
        )

    # Google Drive through the API rather than `uc?export=download`. The `uc`
    # endpoint answers with an HTML virus-scan page for files it cannot scan in
    # one pass -- a permanent per-file failure for the largest books.
    token = env.get("google_access_token", "")
    if not token:
        raise UpstreamError("Google Drive access is not configured on this host", 503)
    return Upstream(
        url=(
            "https://www.googleapis.com/drive/v3/files/"
            f"{quote(file_id, safe='')}?alt=media&supportsAllDrives=true"
        ),
        headers={"Authorization": f"Bearer {token}"},
    )


class UpstreamResponse:
    """An open upstream body, with the four attributes the entrypoints use.

    Standard library only. The panel's egg guarantees Flask, Werkzeug and
    gunicorn but not `requests`, and a single missing import would stop the
    service from starting at all rather than degrade one feature.
    """

    def __init__(self, raw, timeout: float) -> None:
        self._raw = raw
        self._timeout = timeout
        self.status_code = raw.status
        self.headers = raw.headers

    def iter_content(self, chunk_size: int = 64 * 1024, **_ignored):
        while True:
            chunk = self._raw.read(chunk_size)
            if not chunk:
                return
            yield chunk

    def close(self) -> None:
        try:
            self._raw.close()
        except Exception:  # noqa: BLE001 - closing must never mask the transfer result
            logger.debug("upstream close failed", exc_info=True)


def open_upstream(
    upstream: Upstream, range_header: str | None, timeout: tuple[float, float]
) -> UpstreamResponse:
    headers = dict(upstream.headers)
    if range_header:
        headers["Range"] = range_header
    request = urllib.request.Request(upstream.url, headers=headers)
    try:
        raw = urllib.request.urlopen(request, timeout=float(timeout[1]))
    except urllib.error.HTTPError as exc:
        # A 416 is meaningful to the client and must reach it as 416, not 502.
        exc.close()
        raise UpstreamError(
            "Range not satisfiable" if exc.code == 416 else "Upstream error fetching the file",
            416 if exc.code == 416 else 502,
        ) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise UpstreamError("The file could not be fetched") from exc

    response = UpstreamResponse(raw, float(timeout[1]))
    content_type = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    # Google's `uc` endpoint answers with a virus-scan HTML page for large files.
    # Passing that through as a PDF is how a student ends up with a broken file.
    if content_type == "text/html" and response.status_code == 200:
        response.close()
        raise UpstreamError("This file cannot be served through this route", 502)
    if response.status_code not in (200, 206):
        response.close()
        raise UpstreamError("Upstream error fetching the file", 502)
    return response


# --- response helpers ------------------------------------------------------------


def content_disposition(name: str, file_id: str) -> str:
    cleaned = "".join(ch for ch in (name or "") if ch not in "\r\n\0")
    fallback = "".join(
        ch if (ch.isalnum() or ch in " .-_()[]") else "_" for ch in cleaned
    )[:180] or f"{file_id}.pdf"
    encoded = quote(cleaned or fallback, safe="")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"


def cors_headers(origin: str | None, allowed_csv: str) -> dict[str, str]:
    if not origin:
        return {}
    allowed = [o.strip() for o in allowed_csv.split(",") if o.strip()]
    if not allowed or origin in allowed:
        return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
    return {}
