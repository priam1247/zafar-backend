"""Upload panel_downloader/ through the panel's HTTPS file API (no SFTP).

Same safety rules as deploy_panel.py, whose file selection it reuses: .env is
never uploaded and nothing is deleted. Needs PANEL_API_KEY, PANEL_SERVER_UUID,
PANEL_BASE_URL; PANEL_REMOTE_DIR is optional.
"""
from __future__ import annotations

import os
import posixpath
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy_panel import iter_upload_files, remote_root  # noqa: E402

TIMEOUT = 60


def _call(env, method: str, path: str, data: bytes | None = None) -> bytes:
    url = (f"{env['PANEL_BASE_URL'].rstrip('/')}/api/client/servers/"
           f"{env['PANEL_SERVER_UUID'].strip()}/{path}")
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {env['PANEL_API_KEY'].strip()}",
        "Accept": "application/json",
        "Content-Type": "text/plain",
        "User-Agent": "curl/8.5.0",  # some panel firewalls block Python's default
    })
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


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
            _call(env, "POST", f"files/write?{query}", data)
            if _call(env, "GET", f"files/contents?{query}") != data:
                print(f"::error::{rel}: server copy differs from the repo copy")
                return 2
        except urllib.error.HTTPError as exc:
            detail = exc.read(300).decode("utf-8", "replace")
            print(f"::error::{rel}: HTTP {exc.code} {detail}")
            return 2
        except OSError as exc:
            print(f"::error::{rel}: {type(exc).__name__}: {exc}")
            return 2
    print(f"Upload complete: {len(files)} file(s), each read back and matched.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(main())
