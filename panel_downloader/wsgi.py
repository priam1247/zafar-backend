#!/usr/bin/env python3
"""WSGI entrypoint for the panel.

The panel's egg boots a Flask + gunicorn image, so a WSGI callable is the one
thing guaranteed to work there. Werkzeug is already installed by the egg (Flask
depends on it), which is why this file uses it rather than hand-rolling the WSGI
plumbing.
"""
from __future__ import annotations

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
        check_drime_accounts,
        config_from,
        cors_headers,
        get_library_snapshot,
        handle_download,
        verify_library_token,
        warm_library_snapshot,
    )
except ModuleNotFoundError:
    sys.path.insert(0, _HERE)
    from service import (  # noqa: E402
        PANEL_CODE_VERSION,
        _cache_stats,
        check_drime_accounts,
        config_from,
        cors_headers,
        get_library_snapshot,
        handle_download,
        verify_library_token,
        warm_library_snapshot,
    )

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("panel_downloader")


def _config():
    return config_from()


# Report both Drime accounts in this console at boot. The backend's own
# boot log is invisible on hosts that hide service logs (Koyeb free
# tier), and a missing key otherwise fails silently -- the account's
# files simply start failing one by one. The check only logs; it must
# never block or break boot, so any surprise is one WARNING line.
try:
    check_drime_accounts(_config())
except Exception as exc:  # noqa: BLE001 - reporting must never block boot
    logger.warning("Drime startup check failed: %s", type(exc).__name__)
try:
    warm_library_snapshot(_config())
except Exception as exc:  # noqa: BLE001 - warming must never block boot
    logger.warning("library snapshot warm-up failed: %s", type(exc).__name__)


def _library_feed_response(request, config):
    """GET /library.json -- the panel's Drime snapshot for the backend.

    Authenticated with a token derived from STREAM_DL_SECRET (see
    service.library_feed_token), so the endpoint is useless to anyone
    who does not already hold the signing secret, and rotating that
    secret rotates this too. `?refresh=1` forces a synchronous rebuild
    (admin refresh); plain calls serve fresh-or-stale snapshots.
    """
    provided = request.headers.get("Authorization") or ""
    token = provided[7:] if provided[:7].lower() == "bearer " else ""
    if not verify_library_token(config.secret, token):
        return Response('{"detail":"Forbidden"}', status=403, mimetype="application/json")
    force = (request.args.get("refresh") or "") == "1"
    try:
        snapshot = get_library_snapshot(config, force=force)
    except Exception as exc:  # noqa: BLE001 - reported, never leaked to the client
        logger.warning("library feed unavailable: %s", type(exc).__name__)
        return Response(
            '{"detail":"Library snapshot unavailable"}', status=502, mimetype="application/json"
        )
    return Response(json.dumps(snapshot), status=200, mimetype="application/json")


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

    if request.method == "GET" and path == "/library.json":
        return _library_feed_response(request, config)(environ, start_response)

    parts = path.split("/")
    # /dl/drime/{file_id} -- the only download source left.
    if len(parts) == 4 and parts[1] == "dl" and parts[2] == "drime":
        file_id = parts[3]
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

    return Response('{"detail":"Not found"}', status=404, mimetype="application/json")(
        environ, start_response
    )


def _cors_for(request, config) -> dict[str, str]:
    # cors_headers comes from the top-of-file import, which already handles
    # both upload layouts. Importing it here from the package crashed every
    # preflight in the flat layout (files in the server root, no package).
    return {
        **cors_headers(request.headers.get("origin"), config.allowed_origins),
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Range, Content-Type",
    }
