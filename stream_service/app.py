"""Reference streaming download service — a drop-in alternative to the Worker.

This is a **separate, self-contained service**. It imports nothing from the API
and the API imports nothing from it, so nothing here can break the existing
download path. It is not wired up, not routed to, and not referenced by
`config.py` or `auth.py`.

It implements exactly the contract the Cloudflare download proxy already
implements, so a ticket minted by the API works against either host unchanged:

    GET /dl/{source}/{fileId}?exp=<unix>&sig=<b64url>&name=<filename>&ticket=<tok>

    1. verify HMAC-SHA256 over "{source}.{fileId}.{exp}.{ticket}"
    2. reject an expired URL
    3. POST {CLAIM_URL}/drive/claim/{ticket} exactly once  -> spends the allowance
    4. stream the file, honouring Range -> 206 + Content-Range

Why this exists: serving from a machine you control lets the transfer come from
the Drive *API* (`alt=media`) instead of `drive.google.com/uc?export=download`.
The latter answers with an HTML virus-scan interstitial for files it cannot scan
in one pass, which is what currently returns 502 for the largest books.

Run locally:

    STREAM_DL_SECRET=s3cret CLAIM_URL=http://127.0.0.1:8000 \
    FIXTURE_DIR=./fixtures python -m stream_service.app

Then point the API at it with STREAM_DOWNLOAD_BASE_URL and use a ticket minted by
POST /drive/download. See README.md in this folder.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import mimetypes
import os
import time
from dataclasses import dataclass
from urllib.parse import quote

import requests
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

logger = logging.getLogger("stream_service")

# --- upstream adapters -------------------------------------------------------


@dataclass(frozen=True)
class Upstream:
    """Where a byte range is fetched from, and the headers it needs."""

    url: str
    headers: dict[str, str]


class UpstreamError(RuntimeError):
    """Upstream could not serve the file. Carries the status to report."""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


# --- configuration -----------------------------------------------------------


class Settings:
    """Read from the environment on each access so tests can monkeypatch freely."""

    @property
    def secret(self) -> str:
        return os.environ.get("STREAM_DL_SECRET", "")

    @property
    def claim_url(self) -> str:
        return os.environ.get("CLAIM_URL", "").rstrip("/")

    @property
    def fixture_dir(self) -> str:
        """When set, serve from local files instead of Drive — used in dev/tests."""
        return os.environ.get("FIXTURE_DIR", "")

    @property
    def drime_api_key(self) -> str:
        return os.environ.get("DRIME_API_KEY", "")

    @property
    def drime_api_base(self) -> str:
        return os.environ.get("DRIME_API_BASE", "https://app.drime.cloud/api/v1").rstrip("/")

    @property
    def allowed_origins(self) -> list[str]:
        raw = os.environ.get("ALLOWED_ORIGINS", "")
        return [o.strip() for o in raw.split(",") if o.strip()]

    @property
    def claim_timeout_seconds(self) -> float:
        return float(os.environ.get("CLAIM_TIMEOUT_SECONDS", "10"))

    @property
    def upstream_timeout(self) -> tuple[float, float]:
        return (
            float(os.environ.get("UPSTREAM_CONNECT_TIMEOUT", "10")),
            float(os.environ.get("UPSTREAM_READ_TIMEOUT", "120")),
        )


settings = Settings()


# --- signature -----------------------------------------------------------------


def verify_signature(
    secret: str, source: str, file_id: str, expiry: str, signature: str, ticket: str
) -> bool:
    """Constant-time check of the URL signature, with the ticket inside it.

    The ticket is part of the signed message on purpose: if it were a separate
    unsigned parameter, deleting it from the URL would skip the allowance claim
    and download for free. The Cloudflare Worker had exactly that bug.
    """
    if not secret or not signature:
        return False
    message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
    expected = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), message, hashlib.sha256).digest()
    ).decode().rstrip("=")
    return hmac.compare_digest(expected, signature)


def is_expired(expiry: str, now: float | None = None) -> bool:
    try:
        expiry_seconds = int(expiry)
    except (TypeError, ValueError):
        return True
    return (now if now is not None else time.time()) > expiry_seconds


# --- allowance claim -------------------------------------------------------------


def claim(env: Settings, ticket: str) -> tuple[int, str]:
    """Spend the allowance for this ticket. Returns (status, retry_after).

    Status 200/204 means proceed. 429 means the daily allowance is gone, and the
    caller must pass that through with the same Retry-After the API supplied --
    answering 502 there would tell a student to "try again" when trying again can
    never work until midnight.
    """
    if not env.claim_url:
        logger.error("CLAIM_URL is not configured; refusing to serve uncharged bytes")
        return 503, ""

    try:
        response = requests.post(
            f"{env.claim_url}/drive/claim/{quote(ticket, safe='')}",
            headers={"Accept": "application/json"},
            timeout=env.claim_timeout_seconds,
        )
    except requests.RequestException:
        logger.exception("claim request failed")
        return 502, ""

    if response.status_code in (200, 204):
        return 200, ""
    if response.status_code == 429:
        return 429, response.headers.get("Retry-After", "3600")
    if response.status_code == 403:
        # The token was rejected: tampered with, or for someone else's ticket.
        return 403, ""
    logger.error("claim returned %s", response.status_code)
    return 502, ""


# --- upstream ----------------------------------------------------------------


def resolve_upstream(env: Settings, source: str, file_id: str) -> Upstream:
    if env.fixture_dir:
        # Local testing serves from disk; the route never calls this branch.
        raise UpstreamError("fixtures are served locally", 500)

    if source == "drime":
        if not env.drime_api_key:
            raise UpstreamError("Drime is not configured on this host", 503)
        return Upstream(
            url=f"{env.drime_api_base}/file-entries/download/{quote(file_id, safe='')}",
            headers={
                "Authorization": f"Bearer {env.drime_api_key}",
                "Accept": "application/octet-stream, application/pdf, */*",
            },
        )

    # Google Drive through the *API* rather than the public `uc?export=download`
    # endpoint. `uc` answers with an HTML virus-scan page for files it cannot
    # scan in one pass -- a permanent per-file failure for big books. The API
    # does not, and it honours Range.
    #
    # Auth: the API server keeps Drive credentials in its own JSON; this host
    # only needs a download-scoped access token. Provide one via
    # GOOGLE_ACCESS_TOKEN (short-lived, refreshed externally) — this service
    # deliberately holds no long-lived credential of its own.
    token = os.environ.get("GOOGLE_ACCESS_TOKEN", "")
    if not token:
        raise UpstreamError("Google Drive access is not configured on this host", 503)
    return Upstream(
        url=(
            "https://www.googleapis.com/drive/v3/files/"
            f"{quote(file_id, safe='')}?alt=media&supportsAllDrives=true"
        ),
        headers={"Authorization": f"Bearer {token}"},
    )


def open_upstream(
    env: Settings, upstream: Upstream, range_header: str | None
) -> requests.Response:
    if upstream.url.startswith("file://"):
        raise UpstreamError("file:// is handled by open_fixture", 500)
    headers = dict(upstream.headers)
    if range_header:
        headers["Range"] = range_header
    try:
        response = requests.get(
            upstream.url, headers=headers, stream=True, timeout=env.upstream_timeout
        )
    except requests.RequestException as exc:
        raise UpstreamError("The file could not be fetched") from exc

    content_type = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if content_type == "text/html" and response.status_code == 200:
        # Still happens for some Drive files. Say what it is, so the student is
        # told to pick another file instead of retrying forever.
        response.close()
        raise UpstreamError("This file cannot be served through this route", 502)
    if response.status_code not in (200, 206):
        response.close()
        raise UpstreamError("Upstream error fetching the file", 502)
    return response


def open_fixture(env: Settings, file_id: str, range_header: str | None) -> tuple[bytes, int, str]:
    """Read a local fixture. Accepts the id with or without a .pdf suffix."""
    safe = os.path.basename(file_id)
    candidates = [safe, f"{safe}.pdf"]
    path = next(
        (os.path.join(env.fixture_dir, name) for name in candidates
         if os.path.isfile(os.path.join(env.fixture_dir, name))),
        None,
    )
    if path is None:
        raise UpstreamError("File not found", 404)
    with open(path, "rb") as handle:
        data = handle.read()

    if not range_header:
        return data, 200, ""
    try:
        spec = range_header.split("=", 1)[1]
        first, _, last = spec.partition("-")
        start = int(first) if first else 0
        end = int(last) if last else len(data) - 1
    except (IndexError, ValueError) as exc:
        raise UpstreamError("Malformed Range header", 416) from exc
    if start >= len(data):
        raise UpstreamError("Range not satisfiable", 416)
    end = min(end, len(data) - 1)
    return data[start : end + 1], 206, f"bytes {start}-{end}/{len(data)}"


# --- responses ---------------------------------------------------------------


def content_disposition(name: str, file_id: str) -> str:
    cleaned = "".join(ch for ch in (name or "") if ch not in "\r\n\0")
    fallback = "".join(
        ch if (ch.isalnum() or ch in " .-_()[]") else "_" for ch in cleaned
    )[:180] or f"{file_id}.pdf"
    encoded = quote(cleaned or fallback, safe="")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"


def base_headers(request: Request) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Access-Control-Expose-Headers": "Accept-Ranges, Content-Range, Content-Length",
    }
    origin = request.headers.get("origin")
    allowed = settings.allowed_origins
    if origin and (not allowed or origin in allowed):
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    return headers


def error_response(request: Request, message: str, status: int, retry_after: str = "") -> JSONResponse:
    headers = base_headers(request)
    if retry_after:
        headers["Retry-After"] = retry_after
    return JSONResponse({"detail": message}, status_code=status, headers=headers)


# --- app ---------------------------------------------------------------------


app = FastAPI(title="Zafar streaming download service")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    """Liveness only. Says nothing about Drive, Drime or the API."""
    return {"status": "ok"}


@app.options("/dl/{source}/{file_id}")
def preflight(source: str, file_id: str, request: Request) -> Response:
    return Response(status_code=204, headers=base_headers(request))


@app.get("/dl/{source}/{file_id}")
def download(source: str, file_id: str, request: Request):
    if source not in {"google", "drime"}:
        return error_response(request, "Not found", 404)

    expiry = request.query_params.get("exp", "")
    signature = request.query_params.get("sig", "")
    ticket = request.query_params.get("ticket", "")
    name = request.query_params.get("name", f"{file_id}.pdf")

    if not ticket or not signature or not expiry:
        return error_response(request, "Missing or invalid signature", 403)

    # Signature first, before anything touches upstream: a bad link must cost
    # nothing and must not reveal whether a file exists.
    if not verify_signature(settings.secret, source, file_id, expiry, signature, ticket):
        return error_response(request, "Invalid signature", 403)
    if is_expired(expiry):
        return error_response(request, "Link expired — request a fresh one", 403)

    # Spend the allowance once, here, on the first byte range. Resumed ranges
    # carry the same ticket and are answered "charged: false" by the API, so a
    # dropped connection never costs a student a second unit.
    claim_status, retry_after = claim(settings, ticket)
    if claim_status == 429:
        return error_response(request, "Daily download limit reached", 429, retry_after)
    if claim_status == 403:
        return error_response(request, "This download link is no longer valid", 403)
    if claim_status != 200:
        return error_response(request, "The download could not be started. Please try again.", 502)

    headers = base_headers(request)
    headers["Content-Disposition"] = content_disposition(name, file_id)
    range_header = request.headers.get("range")

    if settings.fixture_dir:
        try:
            payload, status, content_range = open_fixture(settings, file_id, range_header)
        except UpstreamError as exc:
            return error_response(request, str(exc), exc.status)
        if content_range:
            headers["Content-Range"] = content_range
            headers["Accept-Ranges"] = "bytes"
        headers["Content-Length"] = str(len(payload))
        return Response(content=payload, status_code=status, headers=headers)

    try:
        upstream = resolve_upstream(settings, source, file_id)
        response = open_upstream(settings, upstream, range_header)
    except UpstreamError as exc:
        return error_response(request, str(exc), exc.status)

    if response.status_code == 206:
        for header in ("Content-Range", "Accept-Ranges", "Content-Length"):
            value = response.headers.get(header)
            if value:
                headers[header] = value
    elif response.headers.get("Content-Length"):
        headers["Content-Length"] = response.headers["Content-Length"]
        headers["Accept-Ranges"] = "bytes"

    guessed = response.headers.get("Content-Type") or mimetypes.guess_type(name)[0]
    if guessed:
        headers["Content-Type"] = guessed

    def body():
        try:
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if chunk:
                    yield chunk
        finally:
            response.close()

    # 206 and the upstream Content-Range are preserved so a client that lost its
    # connection can resume from the byte it reached with the same URL.
    return StreamingResponse(
        body(), status_code=response.status_code, headers=headers
    )
