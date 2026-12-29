#!/usr/bin/env python3
"""WSGI entrypoint for the panel.

The panel's egg boots a Flask + gunicorn image, so a WSGI callable is the one
thing guaranteed to work there. Werkzeug is already installed by the egg (Flask
depends on it), which is why this file uses it rather than hand-rolling the WSGI
plumbing.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import sys
import urllib.parse

from werkzeug.wrappers import Request, Response

_HERE = os.path.dirname(os.path.abspath(__file__))

# Two layouts have to work, because how the folder was uploaded is not something
# the code should depend on:
#
#   <root>/panel_downloader/{wsgi,service}.py   -> import the package
#   <root>/{wsgi,service}.py                    -> files uploaded straight into
#                                                  the server root, no package
#
# Getting this wrong is not subtle in its effect: gunicorn fails to find the
# application and the whole deploy looks dead. So both are tried, and the message
# when neither works says exactly what to look for.
try:
    from panel_downloader.service import (  # noqa: E402
        PANEL_CODE_VERSION,
        _cache_stats,
        config_from,
        cors_headers,
        handle_download,
    )
except ModuleNotFoundError:
    sys.path.insert(0, _HERE)
    from service import (  # noqa: E402
        PANEL_CODE_VERSION,
        _cache_stats,
        config_from,
        cors_headers,
        handle_download,
    )

# The copy job is additive, so its module is optional: a panel uploaded
# without drive_copy.py (easy to miss in the File Manager) must keep serving
# downloads. A missing module disables only /admin/copy-drive, never the panel.
try:
    from panel_downloader import drive_copy  # noqa: E402
except ImportError:
    try:
        import drive_copy  # noqa: E402
    except ImportError:
        drive_copy = None  # type: ignore[assignment]

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("panel_downloader")


def _config():
    return config_from()


def application(environ, start_response):
    request = Request(environ)
    path = request.path.rstrip("/") or "/"
    config = _config()

    if request.method == "GET" and path == "/healthz":
        # Ready means "this host could serve a file": the secret to verify a link,
        # the address to claim an allowance, and a Drime key to fetch with. A
        # health check that passes while any of those is missing is worse than
        # none, because it makes the failure look like the downloader's problem.
        ready = config.ready
        if ready:
            cache_files, cache_bytes = _cache_stats(config)
            body = (
                '{"status":"ok","source":"drime"'
                f',"panel_version":{PANEL_CODE_VERSION}'
                f',"cache_files":{cache_files},"cache_bytes":{cache_bytes}}}'
            )
        else:
            body = (
                '{"status":"unconfigured","missing":"'
                + ",".join(
                    name
                    for name, value in (
                        ("STREAM_DL_SECRET", config.secret),
                        ("CLAIM_URL", config.claim_url),
                        ("DRIME_API_KEY", config.drime_api_key),
                    )
                    if not value
                )
                + '"}'
            )
        return Response(body, status=200 if ready else 503, mimetype="application/json")(
            environ, start_response
        )

    parts = path.split("/")
    # /dl/{source}/{file_id}
    if len(parts) == 4 and parts[1] == "dl":
        source, file_id = parts[2], parts[3]
        if request.method == "OPTIONS":
            return Response(status=204, headers=_cors_for(request, config))(environ, start_response)
        if request.method != "GET":
            return Response(
                '{"detail":"Method not allowed"}', status=405, mimetype="application/json"
            )(environ, start_response)

        query = {key: request.args.getlist(key) for key in request.args}
        reply = handle_download(
            query=query,
            headers={key.lower(): value for key, value in request.headers.items()},
            range_header=request.headers.get("range"),
            source=source,
            file_id=urllib.parse.unquote(file_id),
            config=config,
        )
        # Passing a generator (not a list) makes Werkzeug stream chunk by chunk,
        # so a 40 MB book never sits in memory and the browser gets bytes at once.
        return Response(
            reply.payload(),
            status=reply.status,
            headers=reply.headers,
            direct_passthrough=reply.stream is not None,
        )(environ, start_response)

    # /admin/copy-drive[/status] -- Drive -> Drime copy job (see drive_copy.py).
    if path in ("/admin/copy-drive", "/admin/copy-drive/status"):
        return _copy_admin(request, path, config)(environ, start_response)

    return Response('{"detail":"Not found"}', status=404, mimetype="application/json")(
        environ, start_response
    )


def _json_response(payload, status=200):
    return Response(json.dumps(payload), status=status, mimetype="application/json")


def _copy_admin(request, path, config):
    # This panel is reachable from the internet, so the copy endpoints demand
    # the signing secret as a Bearer token. Reusing it means one fewer secret
    # to manage on this host; it travels in a header, never in a URL (URLs and
    # their query strings are exactly what this service refuses to log).
    given = request.headers.get("Authorization") or ""
    if not config.secret or not hmac.compare_digest(given, f"Bearer {config.secret}"):
        return _json_response({"detail": "Unauthorized"}, status=401)
    if drive_copy is None:
        return _json_response(
            {"detail": "Copy job is not installed on this panel (drive_copy.py missing)"},
            status=503,
        )
    if path == "/admin/copy-drive/status":
        if request.method != "GET":
            return _json_response({"detail": "Method not allowed"}, status=405)
        return _json_response(drive_copy.copy_status())
    if request.method != "POST":
        return _json_response({"detail": "Method not allowed"}, status=405)
    body = request.get_json(silent=True) or {}
    try:
        started = drive_copy.start_copy(
            config, body.get("folderId") or "", body.get("prefix") or ""
        )
    except drive_copy.CopyError as error:
        return _json_response({"detail": str(error)}, status=400)
    if not started:
        return _json_response(
            {"detail": "A copy job is already running", "status": drive_copy.copy_status()},
            status=409,
        )
    return _json_response({"started": True, "status": drive_copy.copy_status()}, status=202)


def _cors_for(request, config) -> dict[str, str]:
    # cors_headers comes from the top-of-file import, which already handles
    # both upload layouts. Importing it here from the package crashed every
    # preflight in the flat layout (files in the server root, no package).
    return {
        **cors_headers(request.headers.get("origin"), config.allowed_origins),
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Range, Content-Type",
    }
