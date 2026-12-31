"""Upload panel_downloader/ through the panel's HTTPS file API (no SFTP).

Same safety rules as deploy_panel.py, whose file selection it reuses: .env is
never uploaded and nothing is deleted. Needs PANEL_API_KEY, PANEL_SERVER_UUID,
PANEL_BASE_URL; PANEL_REMOTE_DIR and PANEL_DAEMON_TYPE are optional.

Panel API shape (this is where the first two live runs went wrong):

  * Upstream Pterodactyl serves files at /api/client/servers/{uuid}/files/*.
  * X Systems runs Hydrodactyl (v6), which moved every daemon-backed route
    under a daemon-typed prefix: /api/client/servers/{wings|elytra|
    calagopus}/{uuid}/files/*. The untyped path answers 404 route-not-found
    for EVERY files route -- observed live 2026-12-31 for files/write, then
    for files/upload -- which looks exactly like "the panel has no file API"
    until the routes are read. The daemon type is auto-detected from the
    generic GET /servers/{uuid} response (meta.daemonType); set
    PANEL_DAEMON_TYPE to override. The detected type is exported to
    $GITHUB_ENV so the workflow's restart step targets the same prefix
    (power also lives under the typed prefix on Hydrodactyl).

Transports, tried in order for each file:

  1. Signed upload -- GET files/upload mints a one-time Wings URL, then the
     file is POSTed there as multipart/form-data. This is the flow the
     panel's web UI itself uses.
  2. Raw write -- POST files/write with the body as the file content.
  3. Legacy multipart POST straight to files/upload (older panels).

Every file is read back with GET files/contents and compared byte-for-byte;
a mismatch fails the deploy instead of leaving a half-written server.
Per-transport failures are printed as single-line ::warning:: annotations
and the final ::error:: names every attempt, so a panel mismatch is
diagnosable from the Actions log/annotations alone.
"""
from __future__ import annotations

import json
import os
import posixpath
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy_panel import iter_upload_files, remote_root  # noqa: E402

TIMEOUT = 60
_USER_AGENT = "curl/8.5.0"  # some panel firewalls block Python's default
_DAEMON_TYPES = ("wings", "elytra", "calagopus")


def _call(env, method: str, path: str, data: bytes | None = None,
          content_type: str = "text/plain") -> bytes:
    """Call {PANEL_BASE_URL}/api/client/{path} with the client API key."""
    url = f"{env['PANEL_BASE_URL'].rstrip('/')}/api/client/{path}"
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {env['PANEL_API_KEY'].strip()}",
        "Accept": "application/json",
        "Content-Type": content_type,
        "User-Agent": _USER_AGENT,
    })
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def _http_detail(exc: urllib.error.HTTPError) -> str:
    """Panel error detail collapsed to one line (annotations are one line)."""
    try:
        text = (exc.read(300) or b"").decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - a diagnostic must never mask the error
        return ""
    return " ".join(text.split())[:300]


def _server_files_path(env, suffix: str) -> str:
    """Daemon-typed files path: servers/{type}/{uuid}/files/{suffix}."""
    daemon_type = (
        env.get("_daemon_type") or env.get("PANEL_DAEMON_TYPE") or "wings"
    ).strip().lower()
    server_uuid = env["PANEL_SERVER_UUID"].strip()
    return f"servers/{daemon_type}/{server_uuid}/files/{suffix}"


def _valid_daemon_type(value: object) -> str | None:
    if isinstance(value, str) and value.strip().lower() in _DAEMON_TYPES:
        return value.strip().lower()
    return None


def _resolve_daemon_type(env) -> str:
    """Configured type, else auto-detect via GET servers/{uuid}, else wings."""
    configured = (env.get("PANEL_DAEMON_TYPE") or "").strip()
    if configured:
        resolved = _valid_daemon_type(configured)
        if resolved is None:
            raise ValueError(
                f"PANEL_DAEMON_TYPE must be one of {', '.join(_DAEMON_TYPES)}; got {configured!r}"
            )
        return resolved
    server_uuid = env["PANEL_SERVER_UUID"].strip()
    try:
        payload = json.loads(_call(env, "GET", f"servers/{server_uuid}"))
    except urllib.error.HTTPError as exc:
        print(
            f"::warning::daemon-type probe (GET servers/{{uuid}}) failed: "
            f"HTTP {exc.code} {_http_detail(exc)} -- assuming 'wings'"
        )
        return "wings"
    except (OSError, ValueError) as exc:
        print(f"::warning::daemon-type probe failed: {exc} -- assuming 'wings'")
        return "wings"
    candidates = []
    if isinstance(payload, dict):
        meta = payload.get("meta") or {}
        data = payload.get("data") or {}
        attributes = data.get("attributes") or {} if isinstance(data, dict) else {}
        candidates = [
            meta.get("daemonType") if isinstance(meta, dict) else None,
            attributes.get("daemonType"),
            attributes.get("daemon_type"),
            attributes.get("daemon"),
        ]
    for candidate in candidates:
        resolved = _valid_daemon_type(candidate)
        if resolved:
            return resolved
    return "wings"


def _export_daemon_type(env, daemon_type: str) -> None:
    """Let later workflow steps (restart) use the typed prefix too."""
    github_env = env.get("GITHUB_ENV")
    if not github_env:
        return
    try:
        with open(github_env, "a", encoding="utf-8") as handle:
            handle.write(f"PANEL_DAEMON_TYPE={daemon_type}\n")
    except OSError:
        pass


def _multipart(filename: str, data: bytes, fields: dict[str, str]) -> tuple[bytes, str]:
    """Build a multipart/form-data body with one file part named ``files``."""
    boundary = "----zafar-deploy-" + uuid.uuid4().hex
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="files"; '
        f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
        + data + b"\r\n"
    )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _upload_signed(env, remote: str, data: bytes) -> None:
    """GET files/upload for a one-time Wings URL, then POST the file there."""
    directory = posixpath.dirname(remote) or "/"
    query = urllib.parse.urlencode({"directory": directory})
    payload = json.loads(_call(env, "GET", _server_files_path(env, f"upload?{query}")))
    node = payload.get("data", payload) if isinstance(payload, dict) else {}
    signed_url = ((node.get("attributes") or {}).get("url") or node.get("url")) if isinstance(node, dict) else None
    if not signed_url:
        raise ValueError(f"signed upload response carried no URL: {str(payload)[:200]}")
    separator = "&" if "?" in signed_url else "?"
    url = f"{signed_url}{separator}{query}"
    body, content_type = _multipart(
        posixpath.basename(remote), data, {"directory": directory}
    )
    # No Authorization header on this hop by design: Wings authenticates the
    # one-time token in the URL itself, and the panel key must not leak to
    # the node URL.
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": content_type,
        "User-Agent": _USER_AGENT,
    })
    response = urllib.request.urlopen(request, timeout=TIMEOUT)
    try:
        response.read()
    except ssl.SSLError:
        # Observed live against Wings: it accepts the upload, responds, then
        # closes the TLS session without close_notify, and Python raises
        # UNEXPECTED_EOF_WHILE_READING while reading the (already-sent)
        # response. Headers were received, so Wings accepted the file; the
        # caller's byte-for-byte read-back comparison is the arbiter, not
        # this response's teardown. Errors during the request itself still
        # propagate above.
        pass
    finally:
        response.close()


def _write_raw(env, remote: str, data: bytes) -> None:
    query = urllib.parse.urlencode({"file": remote})
    _call(env, "POST", _server_files_path(env, f"write?{query}"), data)


def _upload_legacy(env, remote: str, data: bytes) -> None:
    directory = posixpath.dirname(remote) or "/"
    query = urllib.parse.urlencode({"directory": directory})
    body, content_type = _multipart(
        posixpath.basename(remote), data, {"directory": directory}
    )
    _call(env, "POST", _server_files_path(env, f"upload?{query}"), body, content_type)


def _write_file(env, remote: str, data: bytes) -> str:
    """Write one file, negotiating transports. Returns the one that worked.

    Raises RuntimeError listing every transport's failure when none did --
    the per-transport detail is what makes a panel-version mismatch
    diagnosable from the Actions log alone.
    """
    attempts: list[str] = []
    transports = [
        ("signed upload", _upload_signed),
        ("files/write", _write_raw),
        ("legacy upload", _upload_legacy),
    ]
    for label, transport in transports:
        try:
            transport(env, remote, data)
            return label
        except urllib.error.HTTPError as exc:
            detail = f"HTTP {exc.code} {_http_detail(exc)}".rstrip()
            print(f"::warning::{remote}: {label} failed: {detail}")
            attempts.append(f"{label}: {detail}")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            detail = f"{type(exc).__name__}: {exc}"
            print(f"::warning::{remote}: {label} failed: {detail}")
            attempts.append(f"{label}: {detail}")
    raise RuntimeError("; ".join(attempts))


def main(env: dict | None = None) -> int:
    env = os.environ if env is None else env
    missing = [n for n in ("PANEL_BASE_URL", "PANEL_API_KEY", "PANEL_SERVER_UUID") if not env.get(n)]
    if missing:
        print(f"::error::Missing config: {', '.join(missing)}")
        return 2

    try:
        daemon_type = _resolve_daemon_type(env)
    except ValueError as exc:
        print(f"::error::{exc}")
        return 2
    env = {**env, "_daemon_type": daemon_type}
    _export_daemon_type(env, daemon_type)

    base = remote_root(env.get("PANEL_REMOTE_DIR", "."))
    files = list(iter_upload_files())
    if not files:
        print("::error::No files found to upload.")
        return 2

    # Preflight: the typed files/list route proves key + UUID + daemon type
    # all line up before any file is attempted. A failure here is warned,
    # not fatal -- the transports still get their own verdict per file.
    list_query = urllib.parse.urlencode({"directory": base})
    try:
        _call(env, "GET", _server_files_path(env, f"list?{list_query}"))
        print(f"Panel probe OK: server reachable (daemon type '{daemon_type}').")
    except urllib.error.HTTPError as exc:
        print(
            f"::warning::Panel probe failed (daemon type '{daemon_type}'): "
            f"HTTP {exc.code} {_http_detail(exc)}"
        )
    except OSError as exc:
        print(f"::warning::Panel probe failed (daemon type '{daemon_type}'): {exc}")

    for local, rel in files:
        remote = posixpath.join(base, rel.replace(os.sep, "/"))
        query = urllib.parse.urlencode({"file": remote})
        with open(local, "rb") as handle:
            data = handle.read()
        print(f"  uploading {rel} ({len(data)} bytes) -> {remote}")
        try:
            transport = _write_file(env, remote, data)
            if _call(env, "GET", _server_files_path(env, f"contents?{query}")) != data:
                print(f"::error::{rel}: server copy differs from the repo copy")
                return 2
        except urllib.error.HTTPError as exc:
            print(f"::error::{rel}: HTTP {exc.code} {_http_detail(exc)}")
            return 2
        except (OSError, RuntimeError) as exc:
            print(f"::error::{rel}: {exc}")
            return 2
        print(f"  {rel} written via {transport} and verified")
    print(f"Upload complete: {len(files)} file(s), each read back and matched.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(main())
