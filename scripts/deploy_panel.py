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


def _allowed_auth_methods(transport, user: str) -> str:
    """Ask the server which auth methods it accepts (diagnostic only).

    Must run BEFORE any real auth attempt, on a fresh session: after failed
    attempts paramiko's transport no longer answers auth_none ("No existing
    session" — observed live). BadAuthenticationType carries the list in its
    `allowed_types` attribute.
    """
    try:
        transport.auth_none(user)
    except Exception as exc:  # noqa: BLE001 - the message is the diagnostic
        allowed = getattr(exc, "allowed_types", None)
        detail = f"allowed_types={allowed}" if allowed is not None else str(exc)
        return f"{type(exc).__name__}: {detail}"
    return "none (server allowed unauthenticated access?!)"


def _connect(transport, user: str, password: str, private_key_text: str) -> bool:
    """Try key auth (when configured), then password auth. True on success.

    Uses the low-level auth calls rather than Transport.connect(): those can
    be retried sequentially on one transport, connect() cannot.
    """
    transport.start_client()
    _note("AUTH-DIAG server-accepted methods: " + _allowed_auth_methods(transport, user))
    # Catch broad Exception per attempt (SSHException "Bad authentication
    # type", AuthenticationException, callback TypeErrors): a refused method
    # must fall through to the next attempt, never crash the deploy, and the
    # exact refusal is reported per attempt. When the server
    # does not offer a method at all, paramiko raises a plain SSHException
    # ("Bad authentication type") — a refused attempt must fall through to
    # the next method, never crash the deploy. (Observed live: this exact
    # crash turned a clean auth failure into exit 1.)
    if private_key_text:
        key = _load_private_key(private_key_text)
        if key is None:
            _note("AUTH-DIAG SSH key: PANEL_SSH_PRIVATE_KEY is not a parseable private key")
        else:
            try:
                transport.auth_publickey(user, key)
                print("Authenticated via SSH key (PANEL_SSH_PRIVATE_KEY).")
                return True
            except Exception as exc:  # noqa: BLE001 - refused method, try the next
                _note(f"AUTH-DIAG publickey refused: {type(exc).__name__}: {exc} "
                      f"allowed_types={getattr(exc, 'allowed_types', None)}")
    if password:
        # Plain "password" auth first...
        try:
            transport.auth_password(user, password)
            print("Authenticated via password (PANEL_SFTP_PASSWORD).")
            return True
        except Exception as exc:  # noqa: BLE001 - refused method, try the next
            _note(f"AUTH-DIAG password refused: {type(exc).__name__}: {exc} "
                  f"allowed_types={getattr(exc, 'allowed_types', None)}")
        # ...then keyboard-interactive. Many SSH servers (including Go-based
        # SFTP stacks) accept ONLY keyboard-interactive, where auth_password
        # is rejected even with the correct password — the panel web login
        # working proves nothing about which SSH method the server accepts.
        def _handler(title, instructions, prompts):
            return [password for _prompt, _echo in prompts]

        try:
            transport.auth_keyboard_interactive(user, _handler)
            print("Authenticated via keyboard-interactive (PANEL_SFTP_PASSWORD).")
            return True
        except Exception:  # noqa: BLE001 - refused method, try the next
            pass
    return False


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
        transport = paramiko.Transport((host, port))
        try:
            connected = _connect(transport, user, password, private_key_text)
        except Exception as exc:  # noqa: BLE001 - reported just below
            print(
                f"Could not connect to {host}:{port} ({exc}). "
                "Check the host/port variables, or whether the provider "
                "blocks connections from datacenter IPs.",
                file=sys.stderr,
            )
            return 2
        if not connected:
            tried = ", ".join(
                label
                for label, configured in (
                    ("SSH key", private_key_text),
                    ("password + keyboard-interactive", password),
                )
                if configured
            )
            print(
                f"SFTP authentication failed for user {user!r} (tried: {tried}). "
                "Server reports auth options: "
                + _allowed_auth_methods(transport, user)
                + ". If only publickey is listed, register a key on the "
                "panel's SSH Keys page and set PANEL_SSH_PRIVATE_KEY; "
                "otherwise check PANEL_SFTP_PASSWORD is the current panel "
                "account password.",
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
