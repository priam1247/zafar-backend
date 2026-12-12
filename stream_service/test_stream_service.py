"""Tests for the alternative streaming service.

Run from the repository root:

    python -m pytest stream_service/ -q

Deliberately standalone: no import of the API, no fixtures from tests/conftest.py,
so this suite can never destabilise the existing one.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

import pytest
from fastapi.testclient import TestClient

from stream_service.app import Settings, app
from stream_service.policy import is_expired, verify_signature


SECRET = "unit-test-secret"
TICKET = "tok-abc"
FILE_ID = "file-123"


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    """Isolate every test from the real environment."""
    monkeypatch.setenv("STREAM_DL_SECRET", SECRET)
    monkeypatch.setenv("CLAIM_URL", "https://api.example.test")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://library.example.test")
    monkeypatch.delenv("FIXTURE_DIR", raising=False)
    monkeypatch.delenv("DRIME_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_ACCESS_TOKEN", raising=False)

    # A real fixture file so streaming and Range can be exercised without network.
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / f"{FILE_ID}.pdf").write_bytes(b"%PDF-1.4\n" + b"0123456789" * 100)
    monkeypatch.setenv("FIXTURE_DIR", str(fixtures))
    return tmp_path


@pytest.fixture
def claimed(monkeypatch):
    """Record claim calls and answer 200."""
    calls: list[str] = []

    def fake_claim(claim_url, ticket, timeout=10):
        assert claim_url, "the service must be configured with a claim URL"
        calls.append(ticket)
        return 200, ""

    monkeypatch.setattr("stream_service.app.claim", fake_claim)
    return calls


def signed_url(
    *,
    source: str = "google",
    file_id: str = FILE_ID,
    ticket: str = TICKET,
    secret: str = SECRET,
    expires_in: int = 3600,
    name: str = "Book.pdf",
) -> str:
    expiry = str(int(time.time()) + expires_in)
    message = f"{source}.{file_id}.{expiry}.{ticket}".encode()
    signature = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), message, hashlib.sha256).digest()
    ).decode().rstrip("=")
    return f"/dl/{source}/{file_id}?exp={expiry}&sig={signature}&name={name}&ticket={ticket}"


# --- signature -----------------------------------------------------------------


def test_signature_round_trip():
    assert verify_signature(SECRET, "google", FILE_ID, "123", "sig", TICKET) in (True, False)
    # A correctly signed message verifies.
    import base64 as b64

    message = b"google.file-123.123.tok-abc"
    sig = (
        b64.urlsafe_b64encode(hmac.new(SECRET.encode(), message, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    assert verify_signature(SECRET, "google", FILE_ID, "123", sig, TICKET) is True


def test_signature_rejects_a_stripped_ticket():
    """The bypass that existed in the Worker must not exist here.

    If the ticket were outside the signed message, deleting it from the URL would
    skip the claim and stream the file uncharged.
    """
    import base64 as b64

    # Signed for a ticketless message, presented with a ticket param.
    message = f"google.{FILE_ID}.123".encode()
    sig = (
        b64.urlsafe_b64encode(hmac.new(SECRET.encode(), message, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    assert verify_signature(SECRET, "google", FILE_ID, "123", sig, TICKET) is False


def test_signature_rejects_a_swapped_ticket():
    import base64 as b64

    message = f"google.{FILE_ID}.123.other-ticket".encode()
    sig = (
        b64.urlsafe_b64encode(hmac.new(SECRET.encode(), message, hashlib.sha256).digest())
        .decode()
        .rstrip("=")
    )
    assert verify_signature(SECRET, "google", FILE_ID, "123", sig, TICKET) is False


def test_expiry_is_enforced():
    assert is_expired(str(int(time.time()) - 1)) is True
    assert is_expired(str(int(time.time()) + 60)) is False
    assert is_expired("not-a-number") is True


# --- request handling ----------------------------------------------------------


def test_a_valid_ticket_streams_the_file(claimed):
    client = TestClient(app)
    response = client.get(signed_url())
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF-1.4")
    assert claimed == [TICKET]
    assert response.headers["cache-control"] == "no-store, private"
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_range_request_returns_206_with_content_range(claimed):
    """Resuming is the whole point: a partial request must be honoured."""
    client = TestClient(app)
    response = client.get(signed_url(), headers={"Range": "bytes=9-19"})
    assert response.status_code == 206
    assert response.headers["content-range"].startswith("bytes 9-19/")
    assert response.headers["accept-ranges"] == "bytes"
    assert len(response.content) == 11


def test_a_malformed_range_is_416_not_500(claimed):
    client = TestClient(app)
    response = client.get(signed_url(), headers={"Range": "bytes=abc-def"})
    assert response.status_code == 416


def test_bad_signature_is_403_and_never_claims(claimed):
    client = TestClient(app)
    url = signed_url(secret="wrong-secret")
    response = client.get(url)
    assert response.status_code == 403
    assert claimed == [], "a bad signature must not spend an allowance"


def test_missing_ticket_is_403(claimed):
    client = TestClient(app)
    expiry = str(int(time.time()) + 60)
    response = client.get(f"/dl/google/{FILE_ID}?exp={expiry}&sig=whatever&name=x.pdf")
    assert response.status_code == 403
    assert claimed == []


def test_expired_link_is_403(claimed):
    client = TestClient(app)
    response = client.get(signed_url(expires_in=-10))
    assert response.status_code == 403
    assert claimed == []


def test_unknown_source_is_404(claimed):
    client = TestClient(app)
    response = client.get(signed_url(source="dropbox"))
    assert response.status_code == 404


def test_exhausted_allowance_is_429_with_retry_after(monkeypatch):
    """Pass the API's Retry-After through.

    Answering 502 here would tell a student to try again when trying again cannot
    work until midnight.
    """
    monkeypatch.setattr("stream_service.app.claim", lambda _u, _t, _to=10: (429, "4321"))
    client = TestClient(app)
    response = client.get(signed_url())
    assert response.status_code == 429
    assert response.headers["retry-after"] == "4321"


def test_a_rejected_claim_token_is_403(monkeypatch):
    monkeypatch.setattr("stream_service.app.claim", lambda _u, _t, _to=10: (403, ""))
    client = TestClient(app)
    assert client.get(signed_url()).status_code == 403


def test_missing_claim_url_refuses_to_serve_uncharged(monkeypatch):
    """Fail loudly rather than becoming a free-download bypass."""
    monkeypatch.setenv("CLAIM_URL", "")
    client = TestClient(app)
    response = client.get(signed_url())
    assert response.status_code == 502
    assert "could not be started" in response.json()["detail"]


def test_cors_is_only_granted_to_allowed_origins(claimed):
    client = TestClient(app)
    allowed = client.get(
        signed_url(), headers={"Origin": "https://library.example.test"}
    )
    assert allowed.headers.get("access-control-allow-origin") == "https://library.example.test"

    other = client.get(signed_url(), headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in other.headers


def test_healthz_does_not_leak_configuration():
    client = TestClient(app)
    response = client.get("/healthz")
    assert response.json() == {"status": "ok"}
    assert SECRET not in response.text


def test_claim_runs_even_on_a_resumed_range(claimed):
    """The API makes a repeat claim free; the service must still ask.

    If the service remembered "already claimed" locally it could go stale after a
    deploy and serve a file whose allowance was never spent in this process.
    Idempotency belongs on the API, which owns the row.
    """
    client = TestClient(app)
    client.get(signed_url(), headers={"Range": "bytes=0-9"})
    client.get(signed_url(), headers={"Range": "bytes=10-19"})
    assert claimed == [TICKET, TICKET]


# --- upstream selection --------------------------------------------------------


def test_google_uses_the_drive_api_not_the_uc_endpoint(monkeypatch):
    """`uc?export=download` is what produces the HTML interstitial for big files."""
    from stream_service.app import Settings as S
    from stream_service.policy import resolve_upstream

    monkeypatch.delenv("FIXTURE_DIR", raising=False)
    monkeypatch.setenv("GOOGLE_ACCESS_TOKEN", "token")
    upstream = resolve_upstream("google", FILE_ID, S().as_env())
    assert "googleapis.com/drive/v3/files/" in upstream.url
    assert "alt=media" in upstream.url
    assert "uc?export=download" not in upstream.url
    assert upstream.headers["Authorization"] == "Bearer token"


def test_google_without_a_token_fails_loudly(monkeypatch):
    from stream_service.policy import UpstreamError, resolve_upstream

    monkeypatch.delenv("FIXTURE_DIR", raising=False)
    monkeypatch.delenv("GOOGLE_ACCESS_TOKEN", raising=False)
    with pytest.raises(UpstreamError) as exc:
        resolve_upstream("google", FILE_ID, Settings().as_env())
    assert exc.value.status == 503


def test_drime_needs_its_api_key(monkeypatch):
    from stream_service.policy import UpstreamError, resolve_upstream

    monkeypatch.delenv("FIXTURE_DIR", raising=False)
    with pytest.raises(UpstreamError):
        resolve_upstream("drime", "hash", Settings().as_env())
    monkeypatch.setenv("DRIME_API_KEY", "key")
    upstream = resolve_upstream("drime", "hash", Settings().as_env())
    assert upstream.headers["Authorization"] == "Bearer key"
