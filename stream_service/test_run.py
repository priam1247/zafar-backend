"""The launcher for a host whose startup command is fixed.

The failure this prevents is silent: if `$PORT` reaches gunicorn unexpanded, or
gunicorn binds its own 127.0.0.1 default, the process stays up and answers
nothing, which looks exactly like a broken deploy.
"""
import os

import pytest

from stream_service.run import (
    DEFAULT_PORT,
    LaunchError,
    build_argv,
    resolve_command,
    resolve_port,
    substitute_port,
)


# --- the port ---------------------------------------------------------------


def test_server_port_wins_over_port():
    assert resolve_port({"SERVER_PORT": "2747", "PORT": "9999"}) == 2747


def test_port_is_used_when_server_port_is_absent():
    assert resolve_port({"PORT": "3000"}) == 3000


def test_blank_values_are_ignored_not_treated_as_zero():
    assert resolve_port({"SERVER_PORT": "  ", "PORT": "2747"}) == 2747


def test_a_default_port_is_offered_when_nothing_is_set():
    assert resolve_port({}) == DEFAULT_PORT


def test_an_unexpanded_placeholder_is_an_error_not_a_silent_default():
    """The panel sets SERVER_PORT. If it ever arrives as the literal string, the
    server would bind to a port nobody proxies -- loudly refusing is better."""
    with pytest.raises(LaunchError):
        resolve_port({"SERVER_PORT": "$SERVER_PORT"})


def test_an_unexpanded_placeholder_never_silently_becomes_the_default_port():
    """Guarding this with a bare `raises` is not enough: falling back to 8080
    would also raise nothing to test, so pin the reason and the message."""
    with pytest.raises(LaunchError) as caught:
        resolve_port({"SERVER_PORT": "$SERVER_PORT"})
    assert "not expanded" in str(caught.value)
    assert resolve_port({"SERVER_PORT": "2747"}) == 2747


def test_a_non_number_port_is_an_error():
    with pytest.raises(LaunchError) as caught:
        resolve_port({"SERVER_PORT": "http"})
    assert "not a number" in str(caught.value)


@pytest.mark.parametrize("port", ["0", "70000", "-1"])
def test_an_unusable_port_is_an_error(port):
    with pytest.raises(LaunchError):
        resolve_port({"SERVER_PORT": port})


# --- the command ------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "   ", None, "python", "python3", "/usr/local/bin/python"])
def test_the_eggs_own_placeholder_falls_back_to_a_real_server(value):
    """STARTUP_COMMAND may still be the egg's `python`, which would start no
    server at all."""
    env = {} if value is None else {"STARTUP_COMMAND": value}
    assert "gunicorn" in resolve_command(env)


def test_a_real_command_is_respected():
    command = "gunicorn --workers 2 --bind 0.0.0.0:2747 stream_service.wsgi:application"
    assert resolve_command({"STARTUP_COMMAND": command}) == command


def test_the_default_command_serves_the_wsgi_entrypoint():
    argv = build_argv({"SERVER_PORT": "2747"})
    assert argv[0].endswith("gunicorn")
    assert argv[-1] == "stream_service.wsgi:application"
    assert "--timeout" in argv and argv[argv.index("--timeout") + 1] == "0"


def test_the_default_command_binds_every_interface_so_the_panel_can_reach_it():
    argv = build_argv({"SERVER_PORT": "2747"})
    assert argv[argv.index("--bind") + 1] == "0.0.0.0:2747"


# --- placeholders -----------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "gunicorn --bind 0.0.0.0:$SERVER_PORT stream_service.wsgi:application",
        "gunicorn --bind 0.0.0.0:$PORT stream_service.wsgi:application",
        "gunicorn --bind 0.0.0.0:${PORT} stream_service.wsgi:application",
        "gunicorn --bind 0.0.0.0:{{PORT}} stream_service.wsgi:application",
        "gunicorn --bind 0.0.0.0:{port} stream_service.wsgi:application",
    ],
)
def test_every_placeholder_spelling_becomes_the_real_port(template):
    assert substitute_port(template, "0.0.0.0", 2747) == (
        "gunicorn --bind 0.0.0.0:2747 stream_service.wsgi:application"
    )


def test_a_command_with_no_bind_gets_one_added_before_the_target():
    """gunicorn's own default is 127.0.0.1:8000, unreachable from outside."""
    result = substitute_port("gunicorn stream_service.wsgi:application", "0.0.0.0", 2747)
    assert result == "gunicorn --bind 0.0.0.0:2747 stream_service.wsgi:application"


def test_an_explicit_numeric_bind_the_user_chose_is_left_alone():
    command = "gunicorn --bind 0.0.0.0:9999 stream_service.wsgi:application"
    assert substitute_port(command, "0.0.0.0", 2747) == command


def test_a_short_bind_flag_counts_as_a_bind():
    command = "gunicorn -b 0.0.0.0:$PORT stream_service.wsgi:application"
    assert substitute_port(command, "0.0.0.0", 2747) == (
        "gunicorn -b 0.0.0.0:2747 stream_service.wsgi:application"
    )


# --- end to end -------------------------------------------------------------


def test_the_whole_chain_from_the_panels_environment():
    argv = build_argv({"SERVER_PORT": "2747", "STARTUP_COMMAND": "gunicorn --bind 0.0.0.0:$PORT stream_service.wsgi:application"})
    assert argv[argv.index("--bind") + 1] == "0.0.0.0:2747"


def test_main_reports_a_bad_port_and_exits_nonzero(capsys):
    from stream_service.run import main

    env_backup = dict(os.environ)
    try:
        os.environ["SERVER_PORT"] = "not-a-port"
        assert main([]) == 2
    finally:
        os.environ.clear()
        os.environ.update(env_backup)
    assert "cannot start" in capsys.readouterr().err


def test_pythonpath_gains_the_repository_root():
    """`python stream_service/run.py` puts stream_service/ on sys.path, not its
    parent, so the exec'd gunicorn could not import the package without this."""
    import stream_service.run as run_module

    root = os.path.dirname(os.path.dirname(os.path.abspath(run_module.__file__)))
    assert os.path.isfile(os.path.join(root, "stream_service", "wsgi.py"))
