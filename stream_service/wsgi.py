"""WSGI-compatible entrypoint for the streaming service.

The panel's Python egg boots Flask with a *sync* gunicorn worker. A sync worker
cannot serve an ASGI (FastAPI) app, so this module exposes a small WSGI callable
instead, built directly on Werkzeug's request/response objects.

Why not just keep using FastAPI? Because the deploy target decides the runtime,
and the target is WSGI. Rather than fight the egg, this adapts to it. The HTTP
contract is identical to `stream_service/app.py`, and the two are kept honest by
sharing `signing.py` and by the same test suite running against both.

Gunicorn command for that panel:

    gunicorn --workers 1 --threads 8 --timeout 0 wsgi:application

    --workers 1   one process, so a claim is never spent twice from two isolates
    --threads 8   streams run concurrently on threads, which is what this is
    --timeout 0   never kill a long download that is legitimately still going

Readiness: `GET /healthz` returns 200 only when the service can actually serve,
i.e. the secret and claim URL are configured.
"""
from __future__ import annotations

import logging
import os
import time

from werkzeug.wrappers import Request, Response

from stream_service.policy import (
    UpstreamError,
    parse_range,
    claim as claim_allowance,
    content_disposition,
    cors_headers,
    is_expired,
    open_upstream,
    resolve_upstream,
    verify_signature,
)

logger = logging.getLogger("stream_service")

CHUNK = 64 * 1024


def _settings() -> dict[str, str]:
    """Read the environment on every request so a panel restart is the only step."""
    return {
        "secret": os.environ.get("STREAM_DL_SECRET", ""),
        "claim_url": os.environ.get("CLAIM_URL", "").rstrip("/"),
        "fixture_dir": os.environ.get("FIXTURE_DIR", ""),
        "drime_api_key": os.environ.get("DRIME_API_KEY", ""),
        "drime_api_base": os.environ.get(
            "DRIME_API_BASE", "https://app.drime.cloud/api/v1"
        ).rstrip("/"),
        "google_access_token": os.environ.get("GOOGLE_ACCESS_TOKEN", ""),
        "allowed_origins": os.environ.get("ALLOWED_ORIGINS", ""),
        "claim_timeout": os.environ.get("CLAIM_TIMEOUT_SECONDS", "10"),
        "connect_timeout": os.environ.get("UPSTREAM_CONNECT_TIMEOUT", "10"),
        "read_timeout": os.environ.get("UPSTREAM_READ_TIMEOUT", "300"),
    }


def _headers_for(request: Request, env: dict[str, str]) -> dict[str, str]:
    headers = {
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Access-Control-Expose-Headers": "Accept-Ranges, Content-Range, Content-Length",
    }
    headers.update(cors_headers(request.headers.get("origin"), env["allowed_origins"]))
    return headers


def _error(request: Request, env, message: str, status: int, retry_after: str = "") -> Response:
    headers = _headers_for(request, env)
    if retry_after:
        headers["Retry-After"] = retry_after
    body = '{"detail":"%s"}' % message.replace('"', "'")
    headers["Content-Type"] = "application/json"
    return Response(body, status=status, headers=headers)


def _open_fixture(fixture_dir: str, file_id: str, range_header: str | None):
    """Serve a local file, so the contract can be proven without any network."""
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


def _downloader(request: Request, env: dict[str, str], source: str, file_id: str) -> Response:
    expiry = request.args.get("exp", "")
    signature = request.args.get("sig", "")
    ticket = request.args.get("ticket", "")
    name = request.args.get("name", f"{file_id}.pdf")

    if not ticket or not signature or not expiry:
        return _error(request, env, "Missing or invalid signature", 403)

    # Signature before anything else: a bad link costs nothing and reveals nothing.
    if not verify_signature(env["secret"], source, file_id, expiry, signature, ticket):
        return _error(request, env, "Invalid signature", 403)
    if is_expired(expiry, int(time.time())):
        return _error(request, env, "Link expired - request a fresh one", 403)

    status, retry_after = claim_allowance(env["claim_url"], ticket, env["claim_timeout"])
    if status == 429:
        return _error(request, env, "Daily download limit reached", 429, retry_after)
    if status == 403:
        return _error(request, env, "This download link is no longer valid", 403)
    if status != 200:
        return _error(request, env, "The download could not be started. Please try again.", 502)

    headers = _headers_for(request, env)
    headers["Content-Disposition"] = content_disposition(name, file_id)
    range_header = request.headers.get("range")

    if env["fixture_dir"]:
        try:
            payload, code, content_range = _open_fixture(env["fixture_dir"], file_id, range_header)
        except UpstreamError as exc:
            return _error(request, env, str(exc), exc.status)
        if content_range:
            headers["Content-Range"] = content_range
        # Advertised on the 200 too: without it some clients never attempt a
        # resume, they restart the file from zero after an interruption.
        headers["Accept-Ranges"] = "bytes"
        headers["Content-Length"] = str(len(payload))
        headers["Content-Type"] = "application/pdf"
        return Response(payload, status=code, headers=headers)

    try:
        upstream = resolve_upstream(source, file_id, env)
        response = open_upstream(
            upstream,
            range_header,
            (float(env["connect_timeout"]), float(env["read_timeout"])),
        )
    except UpstreamError as exc:
        return _error(request, env, str(exc), exc.status)

    if response.status_code == 206:
        for header in ("Content-Range", "Accept-Ranges", "Content-Length"):
            if response.headers.get(header):
                headers[header] = response.headers[header]
    else:
        if response.headers.get("Content-Length"):
            headers["Content-Length"] = response.headers["Content-Length"]
        headers["Accept-Ranges"] = "bytes"
    headers["Content-Type"] = response.headers.get("Content-Type") or "application/pdf"
    if response.status_code == 416:
        # The range was not satisfiable upstream. Reporting it as 200 would make
        # the client append the whole file to a partial download and corrupt it.
        response.close()
        return _error(request, env, "Range not satisfiable", 416)

    def stream():
        try:
            for chunk in response.iter_content(CHUNK):
                if chunk:
                    yield chunk
        finally:
            response.close()

    # Passing a generator (not a list) makes Werkzeug stream it chunk by chunk,
    # so a 40 MB book never sits in memory and the client sees bytes immediately.
    return Response(stream(), status=response.status_code, headers=headers, direct_passthrough=True)


def application(environ, start_response):
    request = Request(environ)
    env = _settings()
    path = request.path.rstrip("/") or "/"

    if request.method == "GET" and path == "/healthz":
        ready = bool(env["secret"] and env["claim_url"])
        body = '{"status":"%s"}' % ("ok" if ready else "unconfigured")
        return Response(body, status=200 if ready else 503, mimetype="application/json")(
            environ, start_response
        )

    parts = path.split("/")
    # /dl/{source}/{file_id}
    if len(parts) == 4 and parts[1] == "dl":
        source, file_id = parts[2], parts[3]
        if request.method == "OPTIONS":
            return Response(status=204, headers=_headers_for(request, env))(environ, start_response)
        if request.method != "GET":
            return _error(request, env, "Method not allowed", 405)(environ, start_response)
        if source not in {"google", "drime"}:
            return _error(request, env, "Not found", 404)(environ, start_response)
        return _downloader(request, env, source, file_id)(environ, start_response)

    return _error(request, env, "Not found", 404)(environ, start_response)
