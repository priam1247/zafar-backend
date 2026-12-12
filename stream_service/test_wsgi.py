"""Tests for the WSGI entrypoint used by the Flask/gunicorn panel egg.

The panel boots `gunicorn ... wsgi:application`, a sync worker that cannot serve
ASGI. So this path needs to be proven independently, not assumed to match.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

import pytest
from werkzeug.test import Client

from stream_service.wsgi import application

SECRET = "unit-test-secret"
TICKET = "tok-wsgi"
FILE_ID = "file-123"
FILE_BYTES = b"%PDF-1.4\n" + b"0123456789" * 100


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("STREAM_DL_SECRET", SECRET)
    monkeypatch.setenv("CLAIM_URL", "https://api.example.test")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://library.example.test")
    monkeypatch.delenv("DRIME_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_ACCESS_TOKEN", raising=False)

    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / f"{FILE_ID}.pdf").write_bytes(FILE_BYTES)
    monkeypatch.setenv("FIXTURE_DIR", str(fixtures))
    return tmp_path


@pytest.fixture
def claimed(monkeypatch):
    calls: list[str] = []

    def fake_claim(claim_url, ticket, timeout=10):
        calls.append(ticket)
        return 200, ""

    monkeypatch.setattr("stream_service.wsgi.claim_allowance", fake_claim)
    return calls


@pytest.fixture
def client():
    return Client(application)


def url(
    *,
    ticket: str = TICKET,
    secret: str = SECRET,
    extends: int = 3600,
    source: str = "google",
    file_id: str = FILE_ID,
) -> str:
    expiry = str(int(time.time()) + extends)
    message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
    sig = (
        base64.urlsafe_b64encode(hmac.new(secret.encode(), message, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    return f"/dl/{source}/{file_id}?exp={expiry}&sig={sig}&name=Book.pdf&ticket={ticket}"


def test_healthz_is_ready_when_configured(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json["status"] == "ok"


def test_healthz_is_not_ready_without_a_claim_url(client, monkeypatch):
    monkeypatch.setenv("CLAIM_URL", "")
    response = client.get("/healthz")
    assert response.status_code == 503
    assert response.json["status"] == "unconfigured"


def test_a_valid_ticket_streams_the_file(client, claimed):
    response = client.get(url())
    assert response.status_code == 200
    assert response.data.startswith(b"%PDF-1.4")
    assert claimed == [TICKET]
    assert response.headers["Cache-Control"] == "no-store, private"
    assert "attachment" in response.headers["Content-Disposition"]


def test_range_returns_206_with_content_range(client, claimed):
    response = client.get(url(), headers={"Range": "bytes=9-19"})
    assert response.status_code == 206
    assert response.headers["Content-Range"].startswith("bytes 9-19/")
    assert response.headers["Accept-Ranges"] == "bytes"
    assert len(response.data) == 11


def test_resumed_ranges_reassemble_to_the_whole_file(client, claimed):
    """The property that matters: two partial fetches equal the full file."""
    whole = client.get(url()).data
    first = client.get(url(), headers={"Range": "bytes=0-99"}).data
    rest = client.get(url(), headers={"Range": "bytes=100-"}).data
    assert first + rest == whole


def test_bad_signature_is_403_and_never_claims(client, claimed):
    assert client.get(url(secret="nope")).status_code == 403
    assert claimed == []


def test_stripped_ticket_is_403(client, claimed):
    full = url()
    stripped = full.split("&ticket=")[0]
    assert client.get(stripped).status_code == 403
    assert claimed == []


def test_expired_is_403(client, claimed):
    assert client.get(url(extends=-10)).status_code == 403
    assert claimed == []


def test_unknown_source_is_404(client, claimed):
    assert client.get(url(source="dropbox")).status_code == 404


def test_exhausted_allowance_is_429_with_retry_after(client, monkeypatch):
    monkeypatch.setattr(
        "stream_service.wsgi.claim_allowance", lambda _u, _t, _to=10: (429, "4321")
    )
    response = client.get(url())
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "4321"


def test_missing_claim_url_refuses_to_serve(client, monkeypatch):
    monkeypatch.setenv("CLAIM_URL", "")
    response = client.get(url())
    assert response.status_code == 502


def test_malformed_range_is_416(client, claimed):
    assert client.get(url(), headers={"Range": "bytes=abc-def"}).status_code == 416


def test_method_not_allowed(client, claimed):
    assert client.post(url()).status_code == 405


def test_preflight_is_204(client):
    assert client.open(url(), method="OPTIONS").status_code == 204


def test_cors_reflects_only_allowed_origins(client, claimed):
    allowed = client.get(url(), headers={"Origin": "https://library.example.test"})
    assert allowed.headers.get("Access-Control-Allow-Origin") == "https://library.example.test"
    other = client.get(url(), headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in other.headers


def test_google_needs_a_token_and_never_uses_the_uc_endpoint(client, monkeypatch):
    """With FIXTURE_DIR unset, Drive must go through the API."""
    from stream_service.policy import resolve_upstream
    from stream_service.wsgi import _settings

    monkeypatch.setenv("FIXTURE_DIR", "")
    env = _settings()
    with pytest.raises(Exception) as exc:
        resolve_upstream("google", FILE_ID, env)
    assert "not configured" in str(exc.value)

    monkeypatch.setenv("GOOGLE_ACCESS_TOKEN", "tok")
    upstream = resolve_upstream("google", FILE_ID, _settings())
    assert "googleapis.com/drive/v3/files/" in upstream.url
    assert "uc?export=download" not in upstream.url


def test_the_first_response_advertises_range_support(client, claimed):
    """Without Accept-Ranges on the 200, a client that loses the connection
    restarts the whole file instead of resuming from where it stopped."""
    response = client.get(url())
    assert response.status_code == 200
    assert response.headers["Accept-Ranges"] == "bytes"
    assert response.headers["Content-Length"] == str(len(FILE_BYTES))


def test_suffix_range_probe_gets_the_tail(client, claimed):
    """The completeness check a resuming client makes."""
    response = client.get(url(), headers={"Range": "bytes=-16"})
    assert response.status_code == 206
    assert response.headers["Content-Range"] == f"bytes {len(FILE_BYTES) - 16}-{len(FILE_BYTES) - 1}/{len(FILE_BYTES)}"
    assert response.data == FILE_BYTES[-16:]


def test_wsgi_fixture_and_upstream_agree_on_the_same_range(client, claimed):
    from stream_service.policy import parse_range

    expected, _ = parse_range("bytes=10-19", len(FILE_BYTES))
    response = client.get(url(), headers={"Range": "bytes=10-19"})
    assert response.data == expected.slice_of(FILE_BYTES)


def test_upstream_416_is_relayed_not_disguised_as_a_full_file(client, monkeypatch):
    """If the storage box says the range is unsatisfiable, the client must be
    told 416. Answering 200 would make it append a whole file onto a partial
    download and silently corrupt the result."""
    from stream_service import wsgi

    monkeypatch.delenv("FIXTURE_DIR")
    monkeypatch.setenv("DRIME_API_KEY", "k")
    monkeypatch.setattr(wsgi, "claim_allowance", lambda *_a, **_k: (200, ""))

    closed = {"value": False}

    class FakeResponse:
        status_code = 416
        headers = {"Content-Type": "application/pdf"}

        def iter_content(self, _chunk):  # must never be reached
            raise AssertionError("416 body must not be streamed as file content")

        def close(self):
            closed["value"] = True

    monkeypatch.setattr(wsgi, "open_upstream", lambda *_a, **_k: FakeResponse())
    response = client.get(url(source="drime"), headers={"Range": "bytes=999999-"})
    assert response.status_code == 416
    assert closed["value"] is True
