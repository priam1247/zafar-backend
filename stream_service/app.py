"""Streaming download service — ASGI entrypoint (uvicorn / Docker).

A **separate, self-contained service**. It imports nothing from the API and the
API imports nothing from it, so nothing here can break the existing download
path. It is not wired up: the API still mints Worker URLs.

For the Flask-style panel egg (sync gunicorn), use `wsgi.py` instead — same
contract, same `policy.py`.

    GET /dl/{source}/{fileId}?exp=<unix>&sig=<b64url>&name=<file>&ticket=<tok>

    1. verify HMAC-SHA256 over "{source}.{fileId}.{exp}.{ticket}"
    2. reject an expired URL
    3. POST {CLAIM_URL}/drive/claim/{ticket} — the only place an allowance is spent
    4. stream, honouring Range -> 206 + Content-Range

Run locally:

    STREAM_DL_SECRET=s3cret CLAIM_URL=http://127.0.0.1:8000 \
    FIXTURE_DIR=./fixtures uvicorn stream_service.app:app --port 8090
"""
from __future__ import annotations

import logging
import mimetypes
import os

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from stream_service.policy import (
    UpstreamError,
    claim,
    parse_range,
    content_disposition,
    cors_headers,
    is_expired,
    open_upstream,
    resolve_upstream,
    verify_signature,
)

logger = logging.getLogger("stream_service")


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
        return os.environ.get("FIXTURE_DIR", "")

    @property
    def allowed_origins(self) -> str:
        return os.environ.get("ALLOWED_ORIGINS", "")

    def as_env(self) -> dict[str, str]:
        return {
            "secret": self.secret,
            "claim_url": self.claim_url,
            "fixture_dir": self.fixture_dir,
            "drime_api_key": os.environ.get("DRIME_API_KEY", ""),
            "drime_api_base": os.environ.get(
                "DRIME_API_BASE", "https://app.drime.cloud/api/v1"
            ).rstrip("/"),
            "google_access_token": os.environ.get("GOOGLE_ACCESS_TOKEN", ""),
        }

    @property
    def claim_timeout_seconds(self) -> float:
        return float(os.environ.get("CLAIM_TIMEOUT_SECONDS", "10"))

    @property
    def upstream_timeout(self) -> tuple[float, float]:
        return (
            float(os.environ.get("UPSTREAM_CONNECT_TIMEOUT", "10")),
            float(os.environ.get("UPSTREAM_READ_TIMEOUT", "300")),
        )


settings = Settings()


def base_headers(request: Request) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Access-Control-Expose-Headers": "Accept-Ranges, Content-Range, Content-Length",
    }
    headers.update(cors_headers(request.headers.get("origin"), settings.allowed_origins))
    return headers


def error_response(
    request: Request, message: str, status: int, retry_after: str = ""
) -> JSONResponse:
    headers = base_headers(request)
    if retry_after:
        headers["Retry-After"] = retry_after
    return JSONResponse({"detail": message}, status_code=status, headers=headers)


def open_fixture(fixture_dir: str, file_id: str, range_header: str | None):
    """Read a local fixture. Accepts the id with or without a .pdf suffix."""
    safe = os.path.basename(file_id)
    path = next(
        (
            os.path.join(fixture_dir, name)
            for name in (safe, f"{safe}.pdf")
            if os.path.isfile(os.path.join(fixture_dir, name))
        ),
        None,
    )
    if path is None:
        raise UpstreamError("File not found", 404)
    with open(path, "rb") as handle:
        data = handle.read()
    byte_range, status = parse_range(range_header, len(data))
    if status == 416:
        raise UpstreamError("Range not satisfiable", 416)
    if byte_range is None:
        return data, 200, ""
    return byte_range.slice_of(data), 206, byte_range.header(len(data))


app = FastAPI(title="Zafar streaming download service")


@app.get("/healthz")
def healthz() -> JSONResponse:
    """Ready only when the service can actually serve."""
    ready = bool(settings.secret and settings.claim_url)
    return JSONResponse(
        {"status": "ok" if ready else "unconfigured"},
        status_code=200 if ready else 503,
    )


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

    # Signature first: a bad link costs nothing and reveals nothing.
    if not verify_signature(settings.secret, source, file_id, expiry, signature, ticket):
        return error_response(request, "Invalid signature", 403)
    if is_expired(expiry):
        return error_response(request, "Link expired — request a fresh one", 403)

    status, retry_after = claim(settings.claim_url, ticket, settings.claim_timeout_seconds)
    if status == 429:
        return error_response(request, "Daily download limit reached", 429, retry_after)
    if status == 403:
        return error_response(request, "This download link is no longer valid", 403)
    if status != 200:
        return error_response(
            request, "The download could not be started. Please try again.", 502
        )

    headers = base_headers(request)
    headers["Content-Disposition"] = content_disposition(name, file_id)
    range_header = request.headers.get("range")

    if settings.fixture_dir:
        try:
            payload, code, content_range = open_fixture(settings.fixture_dir, file_id, range_header)
        except UpstreamError as exc:
            return error_response(request, str(exc), exc.status)
        if content_range:
            headers["Content-Range"] = content_range
            headers["Accept-Ranges"] = "bytes"
        headers["Content-Length"] = str(len(payload))
        headers["Content-Type"] = "application/pdf"
        return Response(content=payload, status_code=code, headers=headers)

    try:
        upstream = resolve_upstream(source, file_id, settings.as_env())
        response = open_upstream(upstream, range_header, settings.upstream_timeout)
    except UpstreamError as exc:
        return error_response(request, str(exc), exc.status)

    if response.status_code == 206:
        for header in ("Content-Range", "Accept-Ranges", "Content-Length"):
            if response.headers.get(header):
                headers[header] = response.headers[header]
    else:
        if response.headers.get("Content-Length"):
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

    # 206 and Content-Range are preserved so a client that lost its connection
    # resumes from the byte it reached with the same URL.
    return StreamingResponse(body(), status_code=response.status_code, headers=headers)
