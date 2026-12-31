"""Tests for scripts/deploy_panel_api.py transport negotiation.

Regression context (live runs, 2026-12-31): the X Systems Hydrodactyl panel
answered 404 route-not-found for BOTH the untyped ``files/write`` and
``files/upload`` paths. Hydrodactyl v6 serves daemon-backed routes under a
typed prefix -- ``/api/client/servers/{wings|elytra|calagopus}/{uuid}/files/*``
-- and exposes the server's type as ``meta.daemonType`` on the generic
``GET /servers/{uuid}``. The script auto-detects the type (or honours
``PANEL_DAEMON_TYPE``), probes ``files/list`` under the typed prefix, then
negotiates signed-upload -> raw write -> legacy multipart per file, reading
every file back to verify. These tests pin that behaviour against a fake
panel, including single-line ::error::/::warning:: diagnostics.
"""
import importlib.util
import io
import json
import ssl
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
MULTILINE_ERROR = b'{\n    "errors": [\n        {\n            "detail": "route not found"\n        }\n    ]\n}'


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

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _http_error(url, code, body=MULTILINE_ERROR):
    return urllib.error.HTTPError(url, code, "err", {}, io.BytesIO(body))


def _path(request):
    return urllib.parse.urlparse(request.full_url).path


def _preamble(request, daemon_type="wings"):
    """Answer the daemon-type probe and the files/list preflight."""
    path = _path(request)
    if path.endswith("/files/list"):
        return FakeResponse(b"{}")
    if request.get_method() == "GET" and path.rstrip("/").endswith("/servers/uuid-1234"):
        return FakeResponse(json.dumps({
            "data": {"id": "uuid-1234"},
            "meta": {"daemonType": daemon_type},
        }).encode())
    return None


SIGNED_URL_JSON = json.dumps({
    "data": {"attributes": {"url": "https://wings.example.test/upload/file?token=tok1"}}
}).encode()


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
    """Happy path under the typed prefix: probe -> signed upload -> match."""
    wings_seen = {}

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            assert "/servers/wings/uuid-1234/files/upload" in path
            assert request.get_header("Authorization") == "Bearer ptlc_test"
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            wings_seen["auth"] = request.get_header("Authorization")
            wings_seen["body"] = request.data
            wings_seen["url"] = request.full_url
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            assert "/servers/wings/uuid-1234/files/contents" in path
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
    """Panel without files/upload: raw write carries the deploy."""

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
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


def test_all_transports_failing_reports_each_attempt_on_one_line(monkeypatch, tmp_path, capsys):
    """Every transport 404s (the Hydrodactyl untyped-prefix failure mode):
    the ::error:: annotation must carry all attempts on ONE line despite
    the panel's multi-line JSON error bodies."""

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
        raise _http_error(request.full_url, 404)

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 2
    out = capsys.readouterr().out
    error_lines = [line for line in out.splitlines() if line.startswith("::error::service.py:")]
    assert len(error_lines) == 1
    assert "signed upload: HTTP 404" in error_lines[0]
    assert "files/write: HTTP 404" in error_lines[0]
    assert "legacy upload: HTTP 404" in error_lines[0]
    assert "route not found" in error_lines[0]
    # Per-transport warnings are emitted as they happen, too.
    assert out.count("::warning::/service.py:") == 3


def test_read_back_mismatch_fails_the_deploy(monkeypatch, tmp_path, capsys):
    """Every transport "succeeds" but the server copy never matches: the
    deploy must fail (exit 2) naming the read-back mismatches."""

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return FakeResponse(b"")
        if path.endswith("/files/write"):
            return FakeResponse(b"")
        if path.endswith("/files/upload") and request.get_method() == "POST":
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(b"truncated copy")
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 2
    out = capsys.readouterr().out
    assert "signed upload: read-back mismatch" in out
    assert "server copy differs from the repo copy" in out


def test_daemon_type_is_auto_detected_and_exported(monkeypatch, tmp_path):
    """meta.daemonType drives the prefix; $GITHUB_ENV gets it for restart."""
    github_env = tmp_path / "github_env"
    github_env.write_text("")

    def handler(request):
        pre = _preamble(request, daemon_type="elytra")
        if pre is not None:
            return pre
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            assert "/servers/elytra/uuid-1234/files/upload" in path
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            assert "/servers/elytra/uuid-1234/files/contents" in path
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    env = {**ENV, "GITHUB_ENV": str(github_env)}
    assert module.main(env) == 0
    assert "PANEL_DAEMON_TYPE=elytra" in github_env.read_text()


def test_configured_daemon_type_wins_without_probing(monkeypatch, tmp_path):
    def handler(request):
        path = _path(request)
        if path.rstrip("/").endswith("/servers/uuid-1234") and "/files/" not in path:
            raise AssertionError("generic probe must not run when PANEL_DAEMON_TYPE is set")
        if path.endswith("/files/list"):
            assert "/servers/calagopus/uuid-1234/files/list" in path
            return FakeResponse(b"{}")
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main({**ENV, "PANEL_DAEMON_TYPE": "calagopus"}) == 0


def test_invalid_daemon_type_is_config_error(monkeypatch, tmp_path, capsys):
    module = _load_module()
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call network")),
    )
    assert module.main({**ENV, "PANEL_DAEMON_TYPE": "bogus"}) == 2
    assert "PANEL_DAEMON_TYPE" in capsys.readouterr().out


def test_probe_failure_is_warning_not_fatal(monkeypatch, tmp_path, capsys):
    """files/list probe 401s but the signed transport works: deploy proceeds."""

    def handler(request):
        path = _path(request)
        if path.endswith("/files/list"):
            raise _http_error(request.full_url, 401)
        pre = _preamble(request)
        if pre is not None:
            return pre
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, _calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 0
    assert "Panel probe failed" in capsys.readouterr().out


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


def test_signed_upload_tolerates_tls_eof_on_response_read(monkeypatch, tmp_path):
    """Wings closes TLS without close_notify after accepting (live-observed
    UNEXPECTED_EOF_WHILE_READING on every file): headers received means the
    upload was accepted, and read-back verification is the arbiter."""

    class EofResponse(FakeResponse):
        def read(self, *args):
            raise ssl.SSLError("UNEXPECTED_EOF_WHILE_READING")

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return EofResponse(b"")
        if path.endswith("/files/contents"):
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 0
    # Accepted on the signed transport -- no fallback needed.
    assert not any(_path(c).endswith("/files/write") for c in calls)


def test_tls_eof_with_stale_content_falls_through_to_next_transport(monkeypatch, tmp_path, capsys):
    """Wings EOFs AND the file didn't land (stale content read back): the
    signed attempt must not be believed -- files/write carries it."""

    class EofResponse(FakeResponse):
        def read(self, *args):
            raise ssl.SSLError("UNEXPECTED_EOF_WHILE_READING")

    state = {"contents_calls": 0}

    def handler(request):
        pre = _preamble(request)
        if pre is not None:
            return pre
        path = _path(request)
        if path.endswith("/files/upload") and request.get_method() == "GET":
            return FakeResponse(SIGNED_URL_JSON)
        if "wings.example.test" in request.full_url:
            return EofResponse(b"")
        if path.endswith("/files/write"):
            assert request.data == FILE_BYTES
            return FakeResponse(b"")
        if path.endswith("/files/contents"):
            state["contents_calls"] += 1
            if state["contents_calls"] == 1:
                return FakeResponse(b"stale previous copy")
            return FakeResponse(FILE_BYTES)
        raise AssertionError(f"unexpected request: {request.get_method()} {request.full_url}")

    module, calls = _setup(monkeypatch, tmp_path, handler)
    assert module.main(dict(ENV)) == 0
    assert any(_path(c).endswith("/files/write") for c in calls)
    assert "signed upload: read-back mismatch" in capsys.readouterr().out
