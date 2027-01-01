from conftest import auth_headers, claim_ticket


def test_list_papers_requires_auth(client, fake_drive_tree):
    resp = client.get("/drive/papers")
    assert resp.status_code == 401


def test_list_papers_omits_download_url(client, fake_drive_tree, verified_user_token):
    """
    /drive/papers must never hand out a direct download URL — that was
    the quota-bypass hole the signed-URL redesign closes. Only
    /drive/download/{id} should mint a URL.
    """
    resp = client.get("/drive/papers", headers=auth_headers(verified_user_token))
    assert resp.status_code == 200
    for paper in resp.json():
        assert "download_url" not in paper
        assert "url" not in paper


def test_download_enforces_quota(client, fake_drive_tree, verified_user_token, db_session):
    """DAILY_PAPER_LIMIT is set to 3 in tests/conftest.py.

    The allowance is spent at *claim* time (first byte range), not at ticket
    time — but once it is spent, minting refuses immediately (F-007) instead
    of handing out a link whose claim can only fail.
    """
    headers = auth_headers(verified_user_token)

    for _ in range(3):
        resp = client.post("/drive/download/file-1?section=papers", headers=headers)
        assert resp.status_code == 200
        assert "url" in resp.json()
        assert claim_ticket(client, resp.json(), headers).status_code == 200

    # The fourth mint is refused at click time with the claim's own 429.
    resp = client.post("/drive/download/file-1?section=papers", headers=headers)
    assert resp.status_code == 429
    assert resp.headers["x-error-code"] == "limit_reached"
    assert resp.headers["retry-after"]


def test_backdated_tickets_cannot_bypass_the_daily_quota(client, fake_drive_tree, verified_user_token, db_session):
    """A ticket minted yesterday and claimed today spends *today's* allowance.

    Tickets are 24-hour resume handles, so minting before midnight and
    claiming after is a normal flow — but the row's `downloaded_at` used to
    keep its mint-time date. The claim's daily-count subquery and the quota
    endpoint both count `downloaded_at >= midnight`, so ten tickets minted
    (and here, backdated) before midnight could all be claimed "today"
    without ever counting against today: 10 successful claims against a
    limit of 3. Claim must stamp the row with the claim time.
    """
    from datetime import datetime, timedelta, timezone

    from models import DownloadLog

    headers = auth_headers(verified_user_token)
    tickets = [
        client.post("/drive/download/file-1?section=papers", headers=headers).json()
        for _ in range(10)
    ]

    db = db_session()
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    db.query(DownloadLog).update({DownloadLog.downloaded_at: yesterday})
    db.commit()
    db.close()

    statuses = [claim_ticket(client, ticket, headers).status_code for ticket in tickets]
    assert statuses == [200, 200, 200] + [429] * 7

    quota = client.get("/auth/quota", headers=headers).json()
    assert quota["papers_downloaded_today"] == 3
    assert quota["papers_left"] == 0


def test_completed_download_reduces_quota_on_ticket_and_refresh(client, fake_drive_tree, verified_user_token):
    headers = auth_headers(verified_user_token)
    initial_response = client.get("/auth/quota", headers=headers)
    assert initial_response.headers["cache-control"] == "no-store"
    initial = initial_response.json()
    assert initial["papers_left"] == initial["papers_limit"]

    ticket = client.post("/drive/download/file-1?section=papers", headers=headers)
    assert ticket.status_code == 200
    # A ticket alone costs nothing.
    assert ticket.json()["quota"]["papers_downloaded_today"] == 0

    claimed = claim_ticket(client, ticket.json(), headers)
    assert claimed.status_code == 200
    claimed_quota = claimed.json()["quota"]
    assert claimed_quota["papers_downloaded_today"] == 1
    assert claimed_quota["papers_left"] == claimed_quota["papers_limit"] - 1
    refreshed_response = client.get("/auth/quota", headers=headers)
    assert refreshed_response.headers["cache-control"] == "no-store"
    refreshed = refreshed_response.json()
    assert refreshed["papers_downloaded_today"] == 1
    assert refreshed["papers_left"] == initial["papers_limit"] - 1


def test_download_logs_row_per_download(client, fake_drive_tree, verified_user_token, db_session):
    headers = auth_headers(verified_user_token)
    client.post("/drive/download/file-1?section=papers", headers=headers)

    from models import DownloadLog
    db = db_session()
    count = db.query(DownloadLog).count()
    db.close()
    assert count == 1


def test_download_unknown_file_id_404s(client, fake_drive_tree, verified_user_token):
    resp = client.post("/drive/download/does-not-exist?section=papers", headers=auth_headers(verified_user_token))
    assert resp.status_code == 404


def test_book_and_paper_quotas_are_independent(client, fake_drive_tree, verified_user_token):
    """DAILY_BOOK_LIMIT is 2 in tests/conftest.py, separate from papers."""
    headers = auth_headers(verified_user_token)

    resp = client.post("/drive/download/file-1?section=papers", headers=headers)
    assert resp.status_code == 200
    claimed = claim_ticket(client, resp.json(), headers).json()
    assert claimed["quota"]["papers_downloaded_today"] == 1
    assert claimed["quota"]["books_downloaded_today"] == 0


def test_make_signed_download_url_is_verifiable(monkeypatch):
    import base64
    import hashlib
    import hmac

    import config
    monkeypatch.setattr(config.settings, "drime_proxy_base_url", "https://zafar-dl.example.workers.dev")
    monkeypatch.setattr(config.settings, "download_signing_secret", "test-signing-secret")
    monkeypatch.setattr(config.settings, "download_link_ttl_seconds", 300)

    from urllib.parse import unquote

    from auth import make_signed_download_url
    url = make_signed_download_url("DrimeHash_123", "Drime Paper.pdf", ticket="tok-drime")

    assert url.startswith("https://zafar-dl.example.workers.dev/dl/drime/DrimeHash_123?")
    params = dict(p.split("=", 1) for p in url.split("?", 1)[1].split("&"))
    assert {"exp", "sig", "ticket"} <= set(params)

    # The ticket is part of the signed message, so it cannot be stripped from the
    # URL to skip the allowance claim.
    msg = f"drime.DrimeHash_123.{params['exp']}.{unquote(params['ticket'])}".encode()
    expected_sig = hmac.new(b"test-signing-secret", msg, hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode().rstrip("=")
    assert params["sig"] == expected_b64

    # A signature computed without the ticket must NOT match.
    ticketless = f"drime.DrimeHash_123.{params['exp']}".encode()
    ticketless_sig = hmac.new(b"test-signing-secret", ticketless, hashlib.sha256).digest()
    assert params["sig"] != base64.urlsafe_b64encode(ticketless_sig).decode().rstrip("=")


def test_drime_signed_url_uses_panel_base_when_configured(monkeypatch):
    import config
    monkeypatch.setattr(config.settings, "drime_proxy_base_url", "https://study.example.test")
    monkeypatch.setattr(config.settings, "download_signing_secret", "test-signing-secret")

    from auth import make_signed_download_url

    drime_url = make_signed_download_url("hash-1", "Paper.pdf", ticket="tok-d")
    assert drime_url.startswith("https://study.example.test/dl/drime/hash-1?")


def test_a_download_url_cannot_be_minted_without_a_ticket(monkeypatch):
    import config
    monkeypatch.setattr(config.settings, "drime_proxy_base_url", "https://zafar-dl.example.workers.dev")
    monkeypatch.setattr(config.settings, "download_signing_secret", "test-signing-secret")

    import pytest
    from fastapi import HTTPException
    from auth import make_signed_download_url
    with pytest.raises(HTTPException, match="A download ticket is required"):
        make_signed_download_url("file-123", "Some Paper.pdf")


def test_make_signed_download_url_fails_without_signing_config(monkeypatch):
    import config
    monkeypatch.setattr(config.settings, "drime_proxy_base_url", "")
    monkeypatch.setattr(config.settings, "download_signing_secret", "")

    import pytest
    from fastapi import HTTPException
    from auth import make_signed_download_url
    with pytest.raises(HTTPException, match="Download signing is not configured"):
        make_signed_download_url("file-123", "Some Paper.pdf", ticket="tok")


def test_categories_endpoint_returns_distinct_sorted_categories(client, fake_drive_tree, verified_user_token):
    response = client.get("/drive/categories?section=papers", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    assert response.json() == ["Books", "MSCE Maneb"]
    assert response.headers["cache-control"] == "no-store"


def test_download_force_refreshes_stale_tree_before_404(client, monkeypatch, verified_user_token):
    import routers.drive as drive_router

    calls = []
    fresh_file = {"id": "fresh-file", "drime_hash": "fresh-hash", "source": "drime",
                  "name": "Fresh.pdf", "mimeType": "application/pdf", "size": "42", "category": "New"}

    def list_files(section, force_refresh=False):
        calls.append(force_refresh)
        return [fresh_file] if force_refresh else []

    monkeypatch.setattr(drive_router, "_list_section_files", list_files)
    response = client.post(
        "/drive/download/fresh-file?section=papers",
        headers=auth_headers(verified_user_token),
    )
    assert response.status_code == 200
    assert calls == [False, True]


def test_drive_refresh_route_is_removed(client, verified_user_token):
    response = client.post("/drive/refresh", headers=auth_headers(verified_user_token))
    assert response.status_code == 404


def test_api_cors_allows_only_new_production_origin(client):
    new_origin = "https://studymw.netlibrary.dpdns.org"
    allowed = client.options(
        "/auth/login",
        headers={
            "Origin": new_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == new_origin

    for old_origin in (
        "https://library.zafarh.dpdns.org",
        "http://studymw.netlibrary.dpdns.org",
    ):
        denied = client.get("/health", headers={"Origin": old_origin})
        assert "access-control-allow-origin" not in denied.headers


def test_each_section_has_an_independent_daily_quota(client, fake_drive_tree, verified_user_token):
    headers = auth_headers(verified_user_token)
    sections_and_limits = {
        "papers": 3,
        "books": 2,
        "notes": 3,
        "marking-keys": 10,
    }

    for section, limit in sections_and_limits.items():
        for _ in range(limit):
            response = client.post(f"/drive/download/file-1?section={section}", headers=headers)
            assert response.status_code == 200, (section, response.text)
            assert claim_ticket(client, response.json(), headers).status_code == 200, section
        # Over the limit, minting itself refuses (F-007) — there is no ticket
        # left to send to the claim endpoint.
        ticket = client.post(f"/drive/download/file-1?section={section}", headers=headers)
        assert ticket.status_code == 429, (section, ticket.text)
        assert ticket.headers["x-error-code"] == "limit_reached"
        assert ticket.headers["retry-after"]

    quota_response = client.get("/auth/quota", headers=headers)
    assert quota_response.status_code == 200
    quota = quota_response.json()
    assert quota["papers_downloaded_today"] == 3
    assert quota["papers_limit"] == 3
    assert quota["books_downloaded_today"] == 2
    assert quota["books_limit"] == 2
    assert quota["notes_downloaded_today"] == 3
    assert quota["notes_limit"] == 3
    assert quota["marking_keys_downloaded_today"] == 10
    assert quota["marking_keys_limit"] == 10
    assert quota["papers_left"] == quota["books_left"] == 0
    assert quota["notes_left"] == quota["marking_keys_left"] == 0


def test_download_without_section_is_refused(client, fake_drive_tree, verified_user_token):
    response = client.post(
        "/drive/download/file-1",
        headers=auth_headers(verified_user_token),
    )
    assert response.status_code == 422


def test_a_note_cannot_be_downloaded_as_a_paper(client, monkeypatch, verified_user_token):
    """A file outside the requested section is refused without spending quota."""
    import routers.drive as drive_router

    papers = [{
        "id": "file-1", "drime_hash": "hash-1", "source": "drime",
        "name": "Paper One.pdf",
        "mimeType": "application/pdf",
        "size": "1000",
        "category": "MSCE Maneb",
    }]
    notes = [{
        "id": "note-1", "drime_hash": "hash-note", "source": "drime",
        "name": "Note One.pdf",
        "mimeType": "application/pdf",
        "size": "1000",
        "category": "Form 1",
    }]

    monkeypatch.setattr(
        drive_router,
        "_list_section_files",
        lambda section, force_refresh=False: notes if section == "notes" else papers,
    )

    headers = auth_headers(verified_user_token)
    refused = client.post("/drive/download/note-1?section=papers", headers=headers)
    assert refused.status_code == 404

    response = client.post("/drive/download/file-1?section=papers", headers=headers)
    assert response.status_code == 200
    claimed = claim_ticket(client, response.json(), headers).json()
    assert claimed["quota"]["papers_downloaded_today"] == 1


def test_a_ticket_alone_never_spends_the_allowance(client, fake_drive_tree, verified_user_token):
    """Minting 20 tickets must leave the daily allowance untouched.

    Browsers open speculative connections and abandon most of them. Charging at
    ticket time billed students for transfers that never happened -- the reason
    retrying a broken file used up a Books allowance.
    """
    headers = auth_headers(verified_user_token)
    for _ in range(20):
        ticket = client.post("/drive/download/file-1?section=books", headers=headers)
        assert ticket.status_code == 200

    quota = client.get("/auth/quota", headers=headers).json()
    assert quota["books_downloaded_today"] == 0
    assert quota["books_left"] == quota["books_limit"]


def test_resumed_ranges_and_retries_are_free(client, fake_drive_tree, verified_user_token):
    """Claiming the same ticket again costs nothing and never 429s.

    A dropped connection resumes with the same signed URL, so the proxy claims
    the same ticket again. That must be idempotent: the student already paid.
    """
    headers = auth_headers(verified_user_token)
    ticket = client.post("/drive/download/file-1?section=books", headers=headers).json()

    first = claim_ticket(client, ticket, headers)
    assert first.status_code == 200
    assert first.json()["charged"] is True
    assert first.json()["quota"]["books_downloaded_today"] == 1

    for _ in range(10):
        again = claim_ticket(client, ticket, headers)
        assert again.status_code == 200
        assert again.json()["charged"] is False

    quota = client.get("/auth/quota", headers=headers).json()
    assert quota["books_downloaded_today"] == 1


def test_abandoned_downloads_cost_nothing_without_waiting(client, fake_drive_tree, verified_user_token):
    """A ticket that is never claimed is free immediately, not after five minutes.

    The old model held a reservation for `download_link_ttl_seconds`, so a failed
    attempt blocked the shelf for five minutes and the message said "tomorrow".
    """
    headers = auth_headers(verified_user_token)
    for _ in range(2):  # DAILY_BOOK_LIMIT is 2 in tests/conftest.py
        ticket = client.post("/drive/download/file-1?section=books", headers=headers).json()
        assert claim_ticket(client, ticket, headers).status_code == 200

    # Allowance is spent, so the next mint is refused outright (F-007) ...
    blocked = client.post("/drive/download/file-1?section=books", headers=headers)
    assert blocked.status_code == 429

    # ... but the shelf is not "pending" anywhere: the count is exactly the two
    # that actually downloaded.
    quota = client.get("/auth/quota", headers=headers).json()
    assert quota["books_downloaded_today"] == 2


def test_a_claim_token_cannot_be_forged_or_moved_between_tickets(
    client, fake_drive_tree, verified_user_token
):
    """The claim token is an HMAC over (ticket, user, expiry)."""
    headers = auth_headers(verified_user_token)
    ticket = client.post("/drive/download/file-1?section=papers", headers=headers).json()
    token = ticket["url"].split("ticket=")[1].split("&")[0]

    from urllib.parse import unquote

    forged = unquote(token)[:-4] + "AAAA"
    assert client.post(f"/drive/claim/{forged}", headers=headers).status_code == 403
    assert client.post("/drive/claim/not-a-token", headers=headers).status_code == 403

    # The genuine token still works, and only for its own ticket.
    assert claim_ticket(client, ticket, headers).status_code == 200


def test_drime_url_without_panel_base_fails_loudly(monkeypatch):
    """Drime is panel-only: no panel base means a clear 503, never a dead link."""
    import config
    monkeypatch.setattr(config.settings, "drime_proxy_base_url", "")
    monkeypatch.setattr(config.settings, "download_signing_secret", "test-signing-secret")

    import pytest
    from fastapi import HTTPException
    from auth import make_signed_download_url

    with pytest.raises(HTTPException) as excinfo:
        make_signed_download_url("hash-1", "Paper.pdf", ticket="tok")
    assert excinfo.value.status_code == 503
    assert excinfo.value.headers.get("X-Error-Code") == "drime_proxy_unconfigured"


def test_shelves_carry_documents_not_only_pdfs(client, fake_drive_tree, verified_user_token, monkeypatch):
    """Word/PowerPoint files in Drime are study material too: shelves list
    documents (pdf/docx/...), drop non-documents (images), minting keeps
    the real extension, and non-documents refuse like missing files."""
    import drime_service

    docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    files = [
        {"id": "d1", "name": "Notes.docx", "mimeType": docx, "size": "10", "category": "Notes"},
        {"id": "p1", "name": "Paper.pdf", "mimeType": "application/pdf", "size": "10", "category": "MSCE"},
        {"id": "i1", "name": "Photo.png", "mimeType": "image/png", "size": "10", "category": "MSCE"},
    ]
    monkeypatch.setattr(
        drime_service, "list_section_files",
        lambda section, force_refresh=False: list(files),
    )
    headers = auth_headers(verified_user_token)

    resp = client.get("/drive/papers?section=papers", headers=headers)
    assert resp.status_code == 200, resp.text
    assert {item["name"] for item in resp.json()} == {"Notes.docx", "Paper.pdf"}

    mint = client.post("/drive/download/d1?section=papers", headers=headers)
    assert mint.status_code == 200, mint.text
    url = mint.json()["url"]
    assert ".docx" in url and ".docx.pdf" not in url

    refused = client.post("/drive/download/i1?section=papers", headers=headers)
    assert refused.status_code == 404


def test_quota_refused_claim_is_marked_separately_from_failure(client, fake_drive_tree, verified_user_token, db_session):
    """A claim refused because the allowance is spent marks its row
    quota_refused, so the admin overview never reports it as a failed
    download (the frontend's new-tab symptom made flesh)."""
    from models import DownloadLog

    headers = auth_headers(verified_user_token)
    tickets = [
        client.post("/drive/download/file-1?section=papers", headers=headers).json()
        for _ in range(4)  # DAILY_PAPER_LIMIT=3; unconfirmed mints are free
    ]
    statuses = [claim_ticket(client, t, headers).status_code for t in tickets]
    assert statuses == [200, 200, 200, 429]

    db = db_session()
    rows = db.query(DownloadLog).order_by(DownloadLog.id).all()
    assert [r.confirmed for r in rows] == [True, True, True, False]
    assert [r.quota_refused for r in rows] == [False, False, False, True]
    db.close()
