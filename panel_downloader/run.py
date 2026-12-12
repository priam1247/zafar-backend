#!/usr/bin/env python3
"""Start the downloader on a host whose startup command is fixed.

X Systems runs `/usr/local/bin/xs-web python`, which installs the requirements
file and then executes a STARTUP_COMMAND variable. Two traps follow from that:

  * If STARTUP_COMMAND stays at the egg's default `python`, nothing serves HTTP.
  * If a placeholder like `$SERVER_PORT` reaches a command that is not run
    through a shell, gunicorn receives a literal `$SERVER_PORT` and binds
    nothing. The process stays up and answers nothing.

So the fixed command can simply be `python panel_downloader/run.py`, and this
works out the port and builds the gunicorn command itself.

It prints exactly what it decided, so the console alone shows the cause of a
failed deploy.
"""
from __future__ import annotations

import os
import shlex
import sys

HOST = "0.0.0.0"
DEFAULT_PORT = 8080
TOKENS = (
    "{port}", "{{PORT}}", "{{SERVER_PORT}}", "$PORT", "$SERVER_PORT",
    "${PORT}", "${SERVER_PORT}",
)
# "just run python" is the egg's placeholder, not a real command.
PLACEHOLDERS = {
    "",
    "python",
    "python3",
    "/usr/local/bin/python",
    "/usr/local/bin/python3",
    "python panel_downloader/run.py",
    "python3 panel_downloader/run.py",
}
DEFAULT_COMMAND = (
    "gunicorn --workers 1 --threads 8 --timeout 0 --access-logfile - "
    "--bind {host}:{port} panel_downloader.wsgi:application"
)


class LaunchError(RuntimeError):
    pass


def resolve_port(env=None) -> int:
    env = os.environ if env is None else env
    for name in ("SERVER_PORT", "PORT"):
        raw = (env.get(name) or "").strip()
        if not raw:
            continue
        if "$" in raw or "{" in raw:
            raise LaunchError(
                f"{name} is {raw!r}, which the host did not expand. Set it as a plain number."
            )
        try:
            port = int(raw)
        except ValueError as exc:
            raise LaunchError(f"{name} is {raw!r}, which is not a number.") from exc
        if not 1 <= port <= 65535:
            raise LaunchError(f"{name} is {port}, which is not a usable port.")
        return port
    return DEFAULT_PORT


def resolve_command(env=None) -> str:
    env = os.environ if env is None else env
    given = (env.get("STARTUP_COMMAND") or "").strip()
    if given and " ".join(given.split()) not in PLACEHOLDERS:
        return given
    return DEFAULT_COMMAND.format(host=HOST, port="{port}")


def substitute_port(command: str, host: str, port: int) -> str:
    resolved = command
    for token in TOKENS:
        resolved = resolved.replace(token, str(port))
    resolved = resolved.replace("{host}", host)

    argv = shlex.split(resolved)
    if "--bind" in argv or "-b" in argv:
        return resolved
    if not argv or "gunicorn" not in os.path.basename(argv[0]):
        return resolved
    # gunicorn's own default is 127.0.0.1:8000, unreachable from outside.
    argv = argv[:-1] + ["--bind", f"{host}:{port}", argv[-1]]
    return " ".join(shlex.quote(part) for part in argv)


def build_argv(env=None) -> list[str]:
    env = os.environ if env is None else env
    return shlex.split(substitute_port(resolve_command(env), HOST, resolve_port(env)))


def main(argv=None) -> int:
    try:
        resolved = build_argv()
    except LaunchError as exc:
        print(f"[run] cannot start: {exc}", file=sys.stderr, flush=True)
        return 2

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    # `python panel_downloader/run.py` puts panel_downloader/ on sys.path, not its
    # parent, so the exec'd gunicorn could not import the package without this.
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = root + (os.pathsep + existing if existing else "")

    print(f"[run] command : {' '.join(resolved)}", flush=True)
    print(f"[run] cwd     : {os.getcwd()}", flush=True)
    try:
        os.execvpe(resolved[0], resolved, env)
    except FileNotFoundError:
        print(
            f"[run] cannot start: {resolved[0]!r} is not installed. It must be in "
            "requirements.txt so the panel installs it on startup.",
            file=sys.stderr,
            flush=True,
        )
        return 127
    except OSError as exc:
        print(f"[run] cannot start {resolved[0]!r}: {exc}", file=sys.stderr, flush=True)
        return 126
    return 0


if __name__ == "__main__":
    sys.exit(main())
