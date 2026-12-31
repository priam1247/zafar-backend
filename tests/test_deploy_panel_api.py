"""Tests for scripts/deploy_panel_api.py transport negotiation.

Regression context: the first live run died on the first file with
``404 ... route api/client/servers/***/files/write could not be found`` --
the X Systems Hydrodactyl panel does not implement raw ``files/write``.
The script now leads with the signed-upload flow the panel web UI uses and
falls back through the older transports, verifying every file by reading
it back. These tests pin that order against a fake panel.
"""
import importlib.util
import io
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "deploy_panel_api.py"
ENV = {
    "PANEL_BASE_URL": "https://panel.example.test",
    "PANEL_API_KEY": "ptlc_test",
    "PANEL_SERVER_UUID": "uuid-1234",
    "PANEL_REMOTE_DIR": ".",
}
FILE_BYTES = b"panel service bytes\nline two\n"


def _load_module():
    spec = importlib.util.spec_from_file_location("deploy_panel_api_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, body=b"", status=200):
        self._body = body
        self.status = status
        self.status_code = status

    def read(self, *args):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _http_error(url, code):
    return urllib.error.HTTPError(
        url, code, "err", {}, io.BytesIO(b'{"errors":[{"detail":"nope"}]}')
    )


def _path(request):
    return urllib.parse.urlparse(request.full_url).path


def _setup(monkeypatch, tmp_path, handler):
    module = _load_module()
    local = tmp_path / "service.py"
    local.write_bytes(FILE_BYTES)
    monkeypatch.setattr(
        module, "iter_upload_files", lambda: [(str(local), "service.py")]
    )
    calls = []

    def fake_urlopen(request, timeout=None):
        calls.append(request)
        return handler(request)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return module, calls


def test_signed_upload_is_tried_first_and_verified(monkeypatch, tmp_path):
    """Happy path: GET files/upload -> Wings POST -> read-back match."""
    wings_seen = {}

    def handler(request):
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            assert request.get_header("Authorization") == "Bearer ptlc_test"
            return FakeResponse(json.dumps({
                "data": {"attributes": {"url": "https://wings.example.test/upload/file?token=tok1"}}
            }).encode())
        if "wings.example.test" in request.full_url:
            wings_seen["auth"] = request.get_header("Authorization")
            wings_seen["body"] = request.data
            wings_seen["url"] = request.full_url
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 0
    # The panel key is never sent to the Wings hop.
    assert wings_seen["auth"] is None
    assert "directory=%2F" in wings_seen["url"]
    body = wings_seen["body"]
    assert b'name="files"' in body
    assert b'filename="service.py"' in body
    assert FILE_BYTES in body
    # Raw write was not needed at all.
    assert not any(_path(c).endswith("/files/write") for c in calls)


def test_falls_back_to_files_write_when_signed_upload_route_missing(monkeypatch, tmp_path):
    """Hydrodactyl-style panel without files/upload: raw write carries it."""

    def handler(request):
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            raise _http_error(request.full_url, 404)
        if path.endswith("/files/write"):
            assert request.data == FILE_BYTES
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 0


def test_all_transports_failing_reports_each_attempt(monkeypatch, tmp_path, capsys):
    def handler(request):
        raise _http_error(request.full_url, 404)

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 2
    out = capsys.readouterr().out
    assert "signed upload: HTTP 404" in out
    assert "files/write: HTTP 404" in out
    assert "legacy upload: HTTP 404" in out


def test_read_back_mismatch_fails_the_deploy(monkeypatch, tmp_path, capsys):
    def handler(request):
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(json.dumps({
                "data": {"attributes": {"url": "https://wings.example.test/upload/file?token=t"}}
            }).encode())
        if "wings.example.test" in request.full_url:
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(b"truncated copy")
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 2
    assert "differs from the repo copy" in capsys.readouterr().out


@pytest.mark.parametrize("missing", ["PANEL_BASE_URL", "PANEL_API_KEY", "PANEL_SERVER_UUID"])
def test_missing_config_exits_2_without_network(monkeypatch, tmp_path, missing):
    module = _load_module()
    env = dict(ENV)
    env.pop(missing)
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call network")),
    )
    assert module.main(env) == 2
