"""Upload panel_downloader/ to the X Systems panel server over SFTP.

Run by .github/workflows/deploy-panel.yml on every push to main. Kept
dependency-light (paramiko only, installed by the workflow) and deliberately
boring: connect, walk the local folder, put each file, done. Every failure
mode prints a sentence saying which stage died — auth, connection, or a
specific file — because an opaque exit code here costs a round-trip through
the Actions log.

Safety rules (the workflow's contract):
  * `.env` is NEVER uploaded, at any depth. The server's .env holds the real
    STREAM_DL_SECRET / DRIME_API_KEY and must survive every deploy.
  * Nothing is ever deleted on the server. A deploy adds/updates files only.
  * __pycache__/ and .venv/ are skipped.

Configuration comes from the environment (see the workflow):
  PANEL_SFTP_HOST, PANEL_SFTP_PORT, PANEL_SFTP_USER, PANEL_SFTP_PASSWORD,
  PANEL_REMOTE_DIR  "." for the flat layout (server root) or a folder name
                    such as "panel_downloader".
"""
from __future__ import annotations

import os
import posixpath
import sys

LOCAL_ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "panel_downloader")

SKIP_DIRS = {"__pycache__", ".venv"}
SKIP_FILES = {".env"}


def iter_upload_files(root: str = LOCAL_ROOT):
    """Yield (local_path, relpath) for everything a deploy should upload."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name in SKIP_FILES or name.endswith(".pyc"):
                continue
            local = os.path.join(dirpath, name)
            yield local, os.path.relpath(local, root)


def remote_root(remote_dir: str) -> str:
    """''/'.' -> server root; 'panel_downloader' -> /panel_downloader."""
    cleaned = (remote_dir or ".").strip().strip("/")
    return "/" if cleaned in ("", ".") else f"/{cleaned}"


def ensure_remote_dir(sftp, path: str) -> None:
    """mkdir -p over SFTP (sftp.mkdir is single-level)."""
    parts = [part for part in path.split("/") if part]
    current = ""
    for part in parts:
        current = f"{current}/{part}"
        try:
            sftp.stat(current)
        except OSError:
            sftp.mkdir(current)


def main(env: dict | None = None) -> int:
    env = os.environ if env is None else env
    host = env.get("PANEL_SFTP_HOST", "")
    port = int(env.get("PANEL_SFTP_PORT", "2022"))
    user = env.get("PANEL_SFTP_USER", "")
    password = env.get("PANEL_SFTP_PASSWORD", "")
    base = remote_root(env.get("PANEL_REMOTE_DIR", "."))

    if not (host and user and password):
        print("Missing PANEL_SFTP_HOST / PANEL_SFTP_USER / PANEL_SFTP_PASSWORD.", file=sys.stderr)
        return 2

    files = list(iter_upload_files())
    if not files:
        print(f"No files found under {LOCAL_ROOT} — is this the repo root?", file=sys.stderr)
        return 2
    print(f"Uploading {len(files)} file(s) -> sftp://{host}:{port}{base} (user {user})")

    import paramiko

    transport = paramiko.Transport((host, port))
    try:
        try:
            transport.connect(username=user, password=password)
        except paramiko.AuthenticationException:
            print(
                "SFTP authentication failed for user "
                f"{user!r}. Check the PANEL_SFTP_PASSWORD secret is the panel "
                "account password.",
                file=sys.stderr,
            )
            return 2
        except OSError as exc:
            print(
                f"Could not connect to {host}:{port} ({exc}). "
                "Check the host/port variables, or whether the provider "
                "blocks connections from datacenter IPs.",
                file=sys.stderr,
            )
            return 2

        sftp = paramiko.SFTPClient.from_transport(transport)
        ensure_remote_dir(sftp, base)
        for local, rel in files:
            remote = posixpath.join(base, rel.replace(os.sep, "/"))
            ensure_remote_dir(sftp, posixpath.dirname(remote))
            sftp.put(local, remote)
            print(f"  {rel} -> {remote}")
        print("Upload complete.")
        return 0
    finally:
        transport.close()


if __name__ == "__main__":
    sys.exit(main())
