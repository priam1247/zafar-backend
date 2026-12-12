#!/usr/bin/env python3
"""Start the streaming service on a host whose startup command is fixed.

X Systems runs `/usr/local/bin/xs-web python`, which installs
`INSTALL_DEPENDENCIES` and then executes `STARTUP_COMMAND`. Two things make that
fragile if `STARTUP_COMMAND` is a plain gunicorn line:

1. If the egg does not pass the command through a shell, `$PORT` and
   `$SERVER_PORT` inside it are never expanded. gunicorn then fails on a
   literal `0.0.0.0:$PORT` and the server listens on nothing.
2. A missing or empty `STARTUP_COMMAND` leaves the process doing nothing.

So the fixed command can simply be:

    python stream_service/run.py

and this works out the port, picks a sane gunicorn command when none was given,
and substitutes the port into the command if the command still contains a
placeholder. It prints exactly what it resolved, so the console shows why the
server is where it is.

Nothing here imports the service: this process replaces itself with gunicorn, so
it must stay cheap and must not require the packages the service needs.
"""
from __future__ import annotations

import os
import shlex
import sys

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080

# Anything that reduces to "just run python" is the egg's placeholder, not a real
# command, so it must not be executed as the server.
PLACEHOLDERS = {
    "",
    "python",
    "python3",
    "/usr/local/bin/python",
    "/usr/local/bin/python3",
    "python stream_service/run.py",
    "python3 stream_service/run.py",
}

TOKENS = ("{port}", "{{PORT}}", "{{SERVER_PORT}}", "$PORT", "$SERVER_PORT", "${PORT}", "${SERVER_PORT}")

DEFAULT_COMMAND = (
    "gunicorn --workers 1 --threads 8 --timeout 0 --access-logfile - "
    "--bind {host}:{port} stream_service.wsgi:application"
)


class LaunchError(RuntimeError):
    """The host is misconfigured in a way no guess can fix safely."""


def resolve_port(env=None) -> int:
    """SERVER_PORT first, then PORT, then a default the panel still proxies."""
    env = os.environ if env is None else env
    for name in ("SERVER_PORT", "PORT"):
        raw = (env.get(name) or "").strip()
        if not raw:
            continue
        # An unexpanded "$PORT" is the exact failure this module exists to avoid:
        # silently falling back to a different port would look like a dead server.
        if "$" in raw or "{" in raw:
            raise LaunchError(
                f"{name} is set to {raw!r}, which was not expanded by the host. "
                "Set the port as a plain number."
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
    """The command to run, before the port is substituted in."""
    env = os.environ if env is None else env
    given = (env.get("STARTUP_COMMAND") or "").strip()
    if given:
        # Whitespace-insensitive comparison: the panel may store extra spacing.
        if " ".join(given.split()) not in PLACEHOLDERS:
            return given
    return DEFAULT_COMMAND.format(host=DEFAULT_HOST, port="{port}")


def substitute_port(command: str, host: str, port: int) -> str:
    """Replace a port placeholder, or add --bind when the command has no port.

    A real numeric port that the command already names is left alone: the user
    chose it, and overriding a working choice would be surprising.
    """
    resolved = command
    for token in TOKENS:
        resolved = resolved.replace(token, str(port))
    resolved = resolved.replace("{host}", host)

    argv = shlex.split(resolved)
    if "--bind" in argv or "-b" in argv:
        return resolved
    if not argv or "gunicorn" not in os.path.basename(argv[0]):
        return resolved
    # A gunicorn command with no bind at all would listen on gunicorn's own
    # default 127.0.0.1:8000, which the panel cannot reach. The application
    # target is the last argument, so --bind goes just before it.
    argv = argv[:-1] + ["--bind", f"{host}:{port}", argv[-1]]
    return " ".join(shlex.quote(part) for part in argv)


def build_argv(env=None) -> list[str]:
    env = os.environ if env is None else env
    port = resolve_port(env)
    command = substitute_port(resolve_command(env), DEFAULT_HOST, port)
    return shlex.split(command)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv:
            # An explicit command on the command line wins, for local use.
            port = resolve_port()
            command = substitute_port(" ".join(argv), DEFAULT_HOST, port)
            resolved = shlex.split(command)
        else:
            resolved = build_argv()
    except LaunchError as exc:
        print(f"[run] cannot start: {exc}", file=sys.stderr, flush=True)
        return 2

    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)

    env = dict(os.environ)
    # The child must be able to `import stream_service...` even when this script
    # was started as `python stream_service/run.py`, which puts the package
    # directory (not its parent) first on sys.path.
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = root + (os.pathsep + existing if existing else "")

    print(f"[run] port      : {env.get('SERVER_PORT') or env.get('PORT') or DEFAULT_PORT}", flush=True)
    print(f"[run] command   : {' '.join(resolved)}", flush=True)
    print(f"[run] cwd       : {os.getcwd()}", flush=True)

    try:
        os.execvpe(resolved[0], resolved, env)
    except FileNotFoundError:
        print(
            f"[run] cannot start: {resolved[0]!r} is not installed. "
            "Add it to requirements.txt so it is installed on startup.",
            file=sys.stderr,
            flush=True,
        )
        return 127
    except OSError as exc:
        print(f"[run] cannot start {resolved[0]!r}: {exc}", file=sys.stderr, flush=True)
        return 126
    return 0  # unreachable: execvpe replaces this process


if __name__ == "__main__":
    sys.exit(main())
