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
  PANEL_SFTP_HOST, PANEL_SFTP_PORT, PANEL_SFTP_USER,
  PANEL_SFTP_PASSWORD   panel account password, and/or
  PANEL_SSH_PRIVATE_KEY private key whose public half is registered on the
                        panel's SSH Keys page (tried first when set — some
                        SFTP servers refuse plain password auth)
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


def _load_private_key(text: str):
    """Parse a PEM private key of any common type, or return None."""
    import io

    text = text.replace("\r\n", "\n").strip()

    import paramiko

    for key_class in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return key_class.from_private_key(io.StringIO(text))
        except Exception:  # noqa: BLE001 - try the next key type
            continue
    return None


def _note(message: str) -> None:
    """Print a diagnostic AND emit it as a GitHub Actions annotation.

    Annotations are readable via the Checks API, unlike raw job logs — so a
    failed deploy's key facts (per-attempt errors, server-accepted methods)
    can be read without downloading the log blob.
    """
    print(message, file=sys.stderr)
    print(f"::error::{message}")


CONNECTION_TIMEOUT = 30


def _transport(host: str, port: int):
    """A Transport on a socket with a connect/banner timeout.

    Paramiko's default is NO timeout: a stalled peer hangs the deploy
    forever (observed live — a run sat in the upload step for 12+ minutes
    with no output). 30s turns any stall into a named, annotated failure.
    """
    import socket

    import paramiko

    sock = socket.create_connection((host, port), timeout=CONNECTION_TIMEOUT)
    sock.settimeout(CONNECTION_TIMEOUT)
    return paramiko.Transport(sock)



def _probe_allowed(host: str, port: int, user: str):
    """Ask a virgin session which auth methods the server accepts.

    Returns the list (e.g. ['password', 'publickey']) or None when the
    probe itself could not get an answer. Runs on its OWN transport,
    before any real attempt: after failed attempts the session is often
    dead ("No existing session" / EOF — both observed live), which is
    exactly how the previous probe ended up useless.
    """

    transport = _transport(host, port)
    try:
        transport.start_client()
        try:
            transport.auth_none(user)
        except Exception as exc:  # noqa: BLE001 - BadAuthenticationType carries the list
            allowed = getattr(exc, "allowed_types", None)
            if allowed:
                return list(allowed)
            _note(f"AUTH-DIAG probe inconclusive: {type(exc).__name__}: {exc}")
            return None
        return ["none"]
    finally:
        transport.close()


def _attempt(host: str, port: int, user: str, label: str, auth_call) -> object | None:
    """One auth attempt on a FRESH transport. Returns it on success.

    Fresh-per-attempt is load-bearing: observed live, this server drops
    the connection when offered an unregistered public key ("transport
    shut down or saw EOF"), which poisoned every later attempt sharing
    the session ("No existing session" for password). A refused attempt
    must not be able to kill the next one.
    """

    transport = _transport(host, port)
    try:
        transport.start_client()
        auth_call(transport)
        print(f"Authenticated via {label}.")
        _note(f"AUTH-DIAG authenticated via {label}; starting upload")
        return transport
    except Exception as exc:  # noqa: BLE001 - refused method: report, next
        _note(f"AUTH-DIAG {label} refused: {type(exc).__name__}: {exc} "
              f"allowed_types={getattr(exc, 'allowed_types', None)}")
        transport.close()
        return None


def _connect(host: str, port: int, user: str, password: str, private_key_text: str):
    """Probe accepted methods, then attempt ONLY those, each freshly."""
    allowed = _probe_allowed(host, port, user)
    _note(f"AUTH-DIAG server-accepted methods: {allowed}")

    def offered(method: str) -> bool:
        # Unknown probe result: try everything configured (older behaviour).
        return allowed is None or method in allowed

    if private_key_text and offered("publickey"):
        key = _load_private_key(private_key_text)
        if key is None:
            _note("AUTH-DIAG SSH key: PANEL_SSH_PRIVATE_KEY is not a parseable private key")
        else:
            transport = _attempt(
                host, port, user, "SSH key (PANEL_SSH_PRIVATE_KEY)",
                lambda tr: tr.auth_publickey(user, key),
            )
            if transport is not None:
                return transport
    if password and offered("password"):
        transport = _attempt(
            host, port, user, "password (PANEL_SFTP_PASSWORD)",
            lambda tr: tr.auth_password(user, password),
        )
        if transport is not None:
            return transport
    if password and offered("keyboard-interactive"):
        def _handler(title, instructions, prompts):
            return [password for _prompt, _echo in prompts]

        transport = _attempt(
            host, port, user, "keyboard-interactive (PANEL_SFTP_PASSWORD)",
            lambda tr: tr.auth_keyboard_interactive(user, _handler),
        )
        if transport is not None:
            return transport
    return None


def main(env: dict | None = None) -> int:
    env = os.environ if env is None else env
    host = env.get("PANEL_SFTP_HOST", "")
    port = int(env.get("PANEL_SFTP_PORT", "2022"))
    user = env.get("PANEL_SFTP_USER", "")
    password = env.get("PANEL_SFTP_PASSWORD", "")
    private_key_text = env.get("PANEL_SSH_PRIVATE_KEY", "")
    base = remote_root(env.get("PANEL_REMOTE_DIR", "."))

    if not host or not user or not (password or private_key_text):
        print(
            "Missing config: need PANEL_SFTP_HOST, PANEL_SFTP_USER and "
            "PANEL_SFTP_PASSWORD and/or PANEL_SSH_PRIVATE_KEY.",
            file=sys.stderr,
        )
        return 2

    files = list(iter_upload_files())
    if not files:
        print(f"No files found under {LOCAL_ROOT} — is this the repo root?", file=sys.stderr)
        return 2
    print(f"Uploading {len(files)} file(s) -> sftp://{host}:{port}{base} (user {user})")

    import paramiko

    transport = None
    try:
        try:
            transport = _connect(host, port, user, password, private_key_text)
        except Exception as exc:  # noqa: BLE001 - reported just below
            _note(f"AUTH-DIAG could not connect to {host}:{port}: {type(exc).__name__}: {exc}")
            return 2
        if transport is None:
            tried = ", ".join(
                label
                for label, configured in (
                    ("SSH key", private_key_text),
                    ("password", password),
                )
                if configured
            )
            _note(
                f"SFTP authentication failed for user {user!r} (tried: {tried}). "
                "Per-attempt AUTH-DIAG lines above name each refusal."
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
        if transport is not None:
            transport.close()


if __name__ == "__main__":
    # Last-resort guard: this script must never die with a bare traceback
    # (exit 1) before printing why. Two live runs did exactly that.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:  # noqa: BLE001 - flushing is best-effort
        pass
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - reported, then exit 2
        print(f"Unexpected deploy error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
