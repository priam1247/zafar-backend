"""The deploy script's safety rules, tested without a server.

The .env exclusion is load-bearing: one uploaded .env wipes the panel's real
STREAM_DL_SECRET/DRIME_API_KEY. These tests pin the file-selection logic so a
refactor cannot silently start shipping it.
"""
import importlib.util
import os

import pytest

_SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "deploy_panel.py")


@pytest.fixture()
def deploy():
    spec = importlib.util.spec_from_file_location("deploy_panel", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tree(tmp_path):
    (tmp_path / "service.py").write_text("x")
    (tmp_path / ".env").write_text("STREAM_DL_SECRET=real-secret")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "wsgi.py").write_text("x")
    (tmp_path / "nested" / ".env").write_text("nested-secret")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "service.cpython-311.pyc").write_text("x")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("x")
    return tmp_path


def test_env_is_never_uploaded_at_any_depth(deploy, tmp_path):
    rels = {rel for _, rel in deploy.iter_upload_files(str(_tree(tmp_path)))}
    assert ".env" not in rels
    assert os.path.join("nested", ".env") not in rels


def test_real_files_are_uploaded_and_junk_is_skipped(deploy, tmp_path):
    rels = {rel.replace(os.sep, "/") for _, rel in deploy.iter_upload_files(str(_tree(tmp_path)))}
    assert rels == {"service.py", "nested/wsgi.py"}


@pytest.mark.parametrize(
    "remote_dir,expected",
    [
        (".", "/"),
        ("", "/"),
        ("panel_downloader", "/panel_downloader"),
        ("/panel_downloader/", "/panel_downloader"),
    ],
)
def test_remote_root_mapping(deploy, remote_dir, expected):
    assert deploy.remote_root(remote_dir) == expected


def test_missing_password_is_a_clean_error_not_a_stack_trace(deploy, monkeypatch):
    assert deploy.main({"PANEL_SFTP_HOST": "h", "PANEL_SFTP_USER": "u", "PANEL_SFTP_PASSWORD": ""}) == 2


def test_private_key_parsing(deploy):
    paramiko = pytest.importorskip("paramiko")
    import io

    key = paramiko.RSAKey.generate(2048)
    buf = io.StringIO()
    key.write_private_key(buf)
    assert deploy._load_private_key(buf.getvalue()) is not None
    assert deploy._load_private_key("not a key") is None


def test_refused_auth_methods_do_not_crash(deploy):
    """A server that does not offer keyboard-interactive makes paramiko raise
    a plain SSHException ('Bad authentication type'), not
    AuthenticationException. _connect must treat that as 'try next', which is
    the live regression that turned a clean failure into exit 1."""
    paramiko = pytest.importorskip("paramiko")

    class RefusingTransport:
        def start_client(self):
            pass

        def auth_none(self, user):
            exc = paramiko.SSHException("Bad authentication type")
            exc.allowed_types = ["publickey"]
            raise exc

        def auth_password(self, user, password):
            raise paramiko.SSHException("Bad authentication type; allowed types: ['publickey']")

        def auth_keyboard_interactive(self, user, handler):
            # Live runs showed non-SSHException escapes are possible too
            # (callback/type errors) — none may crash the deploy.
            raise TypeError("keyboard-interactive not available")

    assert deploy._connect(RefusingTransport(), "someone", "secret", "") is False
