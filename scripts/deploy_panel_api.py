"""Upload panel_downloader/ through the panel's HTTPS file API (no SFTP).

Same safety rules as deploy_panel.py, whose file selection it reuses: .env is
never uploaded and nothing is deleted. Needs PANEL_API_KEY, PANEL_SERVER_UUID,
PANEL_BASE_URL; PANEL_REMOTE_DIR is optional.

Transports, tried in order for each file (this API has changed shape more
than once across panel versions and forks, so the deploy negotiates):

  1. Signed upload -- GET files/upload mints a one-time Wings URL, then the
     file is POSTed there as multipart/form-data. This is the flow the
     panel's web UI itself uses, so it exists on any panel with a working
     file manager.
  2. Raw write -- POST files/write with the body as the file content.
  3. Legacy multipart POST straight to files/upload (older panels).

Order matters: observed live on the X Systems Hydrodactyl panel
(2026-12-31), POST files/write answers 404 NotFoundHttpException ("route
could not be found") even though upstream Pterodactyl documents it -- hence
signed upload first, raw write as fallback rather than the only path.

Every file is read back with GET files/contents and compared byte-for-byte;
a mismatch fails the deploy instead of leaving a half-written server.
"""
from __future__ import annotations

import json
import os
import posixpath
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy_panel import iter_upload_files, remote_root  # noqa: E402

TIMEOUT = 60
_USER_AGENT = "curl/8.5.0"  # some panel firewalls block Python's default


def _call(env, method: str, path: str, data: bytes | None = None,
          content_type: str = "text/plain") -> bytes:
    url = (f"{env['PANEL_BASE_URL'].rstrip('/')}/api/client/servers/"
           f"{env['PANEL_SERVER_UUID'].strip()}/{path}")
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {env['PANEL_API_KEY'].strip()}",
        "Accept": "application/json",
        "Content-Type": content_type,
        "User-Agent": _USER_AGENT,
    })
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def _http_detail(exc: urllib.error.HTTPError) -> str:
    try:
        return (exc.read(300) or b"").decode("utf-8", "replace").strip()
    except Exception:  # noqa: BLE001 - a diagnostic must never mask the error
        return ""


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
    payload = json.loads(_call(env, "GET", f"files/upload?{query}"))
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
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        response.read()


def _write_raw(env, remote: str, data: bytes) -> None:
    query = urllib.parse.urlencode({"file": remote})
    _call(env, "POST", f"files/write?{query}", data)


def _upload_legacy(env, remote: str, data: bytes) -> None:
    directory = posixpath.dirname(remote) or "/"
    query = urllib.parse.urlencode({"directory": directory})
    body, content_type = _multipart(
        posixpath.basename(remote), data, {"directory": directory}
    )
    _call(env, "POST", f"files/upload?{query}", body, content_type)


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
            attempts.append(f"{label}: HTTP {exc.code} {_http_detail(exc)}".rstrip())
        except (OSError, ValueError, KeyError, TypeError) as exc:
            attempts.append(f"{label}: {type(exc).__name__}: {exc}")
    raise RuntimeError("; ".join(attempts))


def main(env: dict | None = None) -> int:
    env = os.environ if env is None else env
    missing = [n for n in ("PANEL_BASE_URL", "PANEL_API_KEY", "PANEL_SERVER_UUID") if not env.get(n)]
    if missing:
        print(f"::error::Missing config: {', '.join(missing)}")
        return 2

    base = remote_root(env.get("PANEL_REMOTE_DIR", "."))
    files = list(iter_upload_files())
    if not files:
        print("::error::No files found to upload.")
        return 2

    for local, rel in files:
        remote = posixpath.join(base, rel.replace(os.sep, "/"))
        query = urllib.parse.urlencode({"file": remote})
        with open(local, "rb") as handle:
            data = handle.read()
        print(f"  uploading {rel} ({len(data)} bytes) -> {remote}")
        try:
            transport = _write_file(env, remote, data)
            if _call(env, "GET", f"files/contents?{query}") != data:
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
