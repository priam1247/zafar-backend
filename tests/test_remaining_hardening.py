import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from conftest import auth_headers
from fastapi import HTTPException
from starlette.requests import Request


def test_six_simultaneous_downloads_cannot_exceed_quota(
    client, fake_drive_tree, verified_user_token, monkeypatch, tmp_path
):
    """Parallel claims cannot exceed the allowance, and a ticket is free.

    Tickets are minted without spending anything (browsers open speculative
    connections that are often abandoned), so the race is now on claim: exactly
    `limit` of these six simultaneous claims may succeed.
    """
    import main
    import models
    from database import get_db
    from jose import jwt
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    db_path = tmp_path / "concurrent-downloads.sqlite"
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 20},
    )

    @event.listens_for(engine, "connect")
    def sqlite_wal(dbapi_connection, _record):
        dbapi_connection.execute("PRAGMA journal_mode=WAL")
        dbapi_connection.execute("PRAGMA busy_timeout=20000")

    models.Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    claims = jwt.get_unverified_claims(verified_user_token)
    with SessionLocal() as db:
        db.add(models.User(
            id=claims["uid"],
            username=claims["sub"],
            name="Test Student",
            email="student@gmail.com",
            hashed_password="unused",
            is_verified=True,
        ))
        db.commit()

    def override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override_db
    headers = auth_headers(verified_user_token)

    tickets = [
        client.post("/drive/download/file-1?section=papers", headers=headers).json()
        for _ in range(6)
    ]
    # Six tickets, all free: a ticket on its own spends nothing.
    with SessionLocal() as db:
        confirmed_now = (
            db.query(models.DownloadLog)
            .filter_by(user_id=claims["uid"], confirmed=True)
            .count()
        )
    assert confirmed_now == 0

    def claim(ticket):
        from urllib.parse import unquote

        token = unquote(ticket["url"].split("ticket=")[1].split("&")[0])
        return client.post(f"/drive/claim/{token}", headers=headers).status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(claim, tickets))

    assert statuses.count(200) == 3
    assert statuses.count(429) == 3
    with SessionLocal() as db:
        charged = (
            db.query(models.DownloadLog)
            .filter_by(user_id=claims["uid"], category="paper", confirmed=True)
            .count()
        )
        tickets_total = (
            db.query(models.DownloadLog)
            .filter_by(user_id=claims["uid"], category="paper")
            .count()
        )
    assert charged == 3
    assert tickets_total == 6
    engine.dispose()


def test_drive_failures_do_not_echo_folder_or_project_ids(client, fake_drive_tree, verified_user_token, monkeypatch):
    import routers.drive as drive_router

    def failed_walk(*args, **kwargs):
        raise RuntimeError("Drive project secret-project-123 folder secret-folder-456")

    monkeypatch.setattr(drive_router, "list_files_recursive", failed_walk)
    response = client.get("/drive/papers", headers=auth_headers(verified_user_token))
    assert response.status_code == 502
    assert response.json()["detail"] == "The library could not be reached."
    assert "secret-project-123" not in response.text
    assert "secret-folder-456" not in response.text


def test_account_rate_limits_are_separate_behind_a_shared_proxy():
    from rate_limit import limit_request

    request = Request({
        "type": "http",
        "method": "GET",
        "path": "/drive/papers",
        "headers": [],
        "client": ("shared-proxy", 1234),
        "server": ("api", 443),
        "scheme": "https",
        "query_string": b"",
    })
    limit_request(request, "test-shared-proxy", "user-1", limit=1, window=60, ip_limit=20)
    limit_request(request, "test-shared-proxy", "user-2", limit=1, window=60, ip_limit=20)
    try:
        limit_request(request, "test-shared-proxy", "user-1", limit=1, window=60, ip_limit=20)
    except HTTPException as exc:
        assert exc.status_code == 429
    else:
        raise AssertionError("the same account should have exhausted its own bucket")


def test_password_reset_revokes_tokens_issued_before_reset(client, db_session):
    client.post("/auth/register", json={"name": "Reset Test", "email": "reset-session@gmail.com", "password": "before-pass"})
    from models import User

    db = db_session()
    user = db.query(User).filter_by(email="reset-session@gmail.com").first()
    user.is_verified = True
    from routers.auth import _hash_code
    user.reset_code = _hash_code("123456")
    user.reset_code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    db.commit()
    db.close()

    login = client.post("/auth/login", data={"email": "reset-session@gmail.com", "password": "before-pass"})
    token = login.json()["access_token"]
    reset = client.post("/auth/reset-password", json={
        "email": "reset-session@gmail.com",
        "code": "123456",
        "new_password": "after-pass",
    })
    assert reset.status_code == 200
    old_session = client.get("/auth/me", headers=auth_headers(token))
    assert old_session.status_code == 401

    new_login = client.post("/auth/login", data={"email": "reset-session@gmail.com", "password": "after-pass"})
    assert new_login.status_code == 200
    assert client.get("/auth/me", headers=auth_headers(new_login.json()["access_token"])).status_code == 200


def test_forwarded_for_spoofing_does_not_change_socket_ip_bucket():
    from rate_limit import client_ip, limit_request

    def request_with_xff(value):
        return Request({
            "type": "http", "method": "GET", "path": "/", "scheme": "http",
            "headers": [(b"x-forwarded-for", value.encode())],
            "client": ("same-socket", 9000), "server": ("api", 80), "query_string": b"",
        })

    first = request_with_xff("203.0.113.10")
    second = request_with_xff("198.51.100.20")
    assert client_ip(first) == client_ip(second) == "same-socket"
    limit_request(first, "forged-xff-test", limit=1, window=60)
    try:
        limit_request(second, "forged-xff-test", limit=1, window=60)
    except HTTPException as exc:
        assert exc.status_code == 429
    else:
        raise AssertionError("forged X-Forwarded-For must not create a second bucket")


def test_private_docs_are_disabled_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_drive_health_returns_counts_not_names_or_ids(client, verified_user_token, monkeypatch):
    import routers.drive as drive_router

    monkeypatch.setattr(drive_router, "list_children", lambda _root: [
        {"id": "hidden-folder-id", "name": "Sensitive Name", "mimeType": "application/vnd.google-apps.folder"},
        {"id": "hidden-file-id", "name": "Private File", "mimeType": "application/pdf"},
    ])
    response = client.get("/drive/health", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    body = response.json()
    assert body["connected"] is True
    assert body["top_level_items_count"] == 2
    assert body["folders_count"] == 1
    # No Drive-sourced name or ID is ever echoed -- only the five section names
    # this code defines itself ("Sensitive Name" is a folder in the Drive tree).
    assert "hidden-folder-id" not in response.text
    assert "Sensitive Name" not in response.text
    assert "hidden-file-id" not in response.text and "Private File" not in response.text
    # Every expected section is missing here, so the operator gets a list of names.
    assert body["sections_expected"] == 5
    assert set(body["missing_sections"]) == {"Past Papers", "Primary", "Books", "Notes", "Marking Keys"}


def test_drive_health_names_only_the_sections_that_are_actually_missing(
    client, verified_user_token, monkeypatch
):
    """After a root swap, a silently-empty library must look like a misconfiguration.

    Changing DRIVE_ROOT_FOLDER_ID to an unshared or wrong folder lists fine and
    then resolves every section to nothing, which is indistinguishable from an
    empty library. Naming the missing sections makes the cause obvious.
    """
    import routers.drive as drive_router

    monkeypatch.setattr(drive_router, "list_children", lambda _root: [
        {"id": "id-pp", "name": "Past Papers", "mimeType": "application/vnd.google-apps.folder"},
        {"id": "id-bk", "name": "books", "mimeType": "application/vnd.google-apps.folder"},
        {"id": "id-x", "name": "Something Private", "mimeType": "application/vnd.google-apps.folder"},
    ])
    body = client.get("/drive/health", headers=auth_headers(verified_user_token)).json()
    # Case-insensitive match, exactly like find_child_folder.
    assert "Books" not in body["missing_sections"]
    assert "Past Papers" not in body["missing_sections"]
    assert set(body["missing_sections"]) == {"Primary", "Notes", "Marking Keys"}
    assert body["sections_found"] == 2
    assert "Something Private" not in str(body)


def test_user_out_does_not_expose_internal_username(client, verified_user_token):
    response = client.get("/auth/me", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    assert "username" not in response.json()


def test_worker_uses_authenticated_media_download_and_forwards_range():
    from pathlib import Path

    worker = Path("cloudflare-worker/download-proxy/worker.js").read_text()
    # The library folder is restricted to the service account, so downloads go
    # through the authenticated Drive media endpoint. The anonymous uc path
    # only ever returned HTML pages there -- and was misreported as a size cap.
    assert "googleapis.com/drive/v3/files/" in worker
    assert "alt=media" in worker
    assert "oauth2.googleapis.com/token" in worker
    assert "GOOGLE_SERVICE_ACCOUNT_JSON" in worker
    assert "drive.google.com/uc?export=download" not in worker
    assert "file_too_large" not in worker
    assert 'request.headers.get("Range")' in worker
    assert 'upstreamHeaders.set("Range", range)' in worker
    assert "cacheEverything: true" not in worker
    assert "cacheTtl: 86400" not in worker


def test_drive_walk_has_no_depth_limit(monkeypatch):
    """Every level of the tree is listed, however deep it goes.

    A depth cap used to omit descendants silently, so material that existed in
    Drive simply never appeared on the shelf with nothing to explain why.
    """
    import drive_service
    from config import settings

    monkeypatch.setattr(settings, "drive_max_depth", 1)
    drive_service.clear_cache()
    children = {
        "root": [{"id": "folder-1", "name": "One", "mimeType": "application/vnd.google-apps.folder"}],
        "folder-1": [{"id": "folder-2", "name": "Two", "mimeType": "application/vnd.google-apps.folder"}],
        "folder-2": [{"id": "folder-3", "name": "Three", "mimeType": "application/vnd.google-apps.folder"}],
        "folder-3": [{"id": "pdf-deep", "name": "Deep Paper.pdf", "mimeType": "application/pdf"}],
    }
    monkeypatch.setattr(drive_service, "list_children", lambda folder: children.get(folder, []))
    files = drive_service.list_files_recursive("root", force_refresh=True)
    drive_service.clear_cache()

    assert [f["id"] for f in files] == ["pdf-deep"], files
    assert files[0]["category"] == "Three"


def test_error_code_is_carried_by_exception_not_english_copy():
    from errors import APIError
    from main import http_error_handler

    request = Request({
        "type": "http", "method": "GET", "path": "/", "scheme": "http",
        "headers": [], "client": ("test", 1), "server": ("api", 80), "query_string": b"",
    })
    response = asyncio.run(http_error_handler(request, APIError(403, "Changed copy", "email_not_verified")))
    assert response.headers["x-error-code"] == "email_not_verified"
    plain = asyncio.run(http_error_handler(request, HTTPException(403, "Email not verified")))
    assert "x-error-code" not in plain.headers


def test_section_id_cache_uses_tree_ttl(monkeypatch):
    import routers.drive as drive_router
    from config import settings

    clock = [100.0]
    monkeypatch.setattr(settings, "drive_cache_ttl_seconds", 5)
    monkeypatch.setattr(drive_router, "time", SimpleNamespace(time=lambda: clock[0]))
    calls = []
    monkeypatch.setattr(drive_router, "find_child_folder", lambda root, name: calls.append(name) or "folder-id")
    monkeypatch.setattr(drive_router, "_section_id_cache", {})
    assert drive_router._section_folder_id("papers") == "folder-id"
    clock[0] = 104.0
    assert drive_router._section_folder_id("papers") == "folder-id"
    clock[0] = 106.0
    assert drive_router._section_folder_id("papers") == "folder-id"
    assert len(calls) == 2


def test_email_sends_are_counted_and_warned_but_never_block_signup(client, monkeypatch, caplog):
    """Past the daily counter, registration still works.

    The counter mirrors Gmail's own ceiling. When it tripped, every student got a
    429 that locked them out of signup and password reset until midnight -- a cap
    they could do nothing about. Now exhaustion is logged and the send is still
    attempted, so a genuinely throttled Gmail produces its own delivery error.
    """
    from config import settings

    monkeypatch.setattr(settings, "email_daily_limit", 2)
    monkeypatch.setattr(settings, "email_daily_warn_threshold", 1)
    with caplog.at_level(logging.WARNING, logger="email_utils"):
        first = client.post("/auth/register", json={"name": "One", "email": "one-cap@gmail.com", "password": "pass1234"})
        second = client.post("/auth/register", json={"name": "Two", "email": "two-cap@gmail.com", "password": "pass1234"})
        past_the_limit = client.post(
            "/auth/register", json={"name": "Three", "email": "three-cap@gmail.com", "password": "pass1234"}
        )
    assert first.status_code == second.status_code == 201
    assert "Gmail daily send counter reached" in caplog.text
    # Still succeeds: the counter is a warning, not a lock.
    assert past_the_limit.status_code == 201, past_the_limit.text


def test_registration_and_resend_return_503_on_smtp_failure(client, monkeypatch):
    import email_utils

    def fail(_email, _code):
        raise email_utils.EmailDeliveryError("provider internals should not reach the response")

    monkeypatch.setattr(email_utils, "send_code", fail)
    registered = client.post("/auth/register", json={"name": "SMTP Test", "email": "smtp-fail@gmail.com", "password": "pass1234"})
    assert registered.status_code == 503
    assert registered.headers["x-error-code"] == "email_delivery_failed"
    resent = client.post("/auth/resend", json={"email": "smtp-fail@gmail.com"})
    assert resent.status_code == 503
    assert "provider internals" not in resent.text


def test_register_conflict_codes_distinguish_verified_and_unverified(client, db_session):
    """Only *verified* accounts get a 409; pending ones stay neutral (H5-1).

    A verified owner already knows they signed up, so telling them so is not a
    leak. Telling a stranger that an address is mid-verification is.
    """
    client.post("/auth/register", json={"name": "Conflict", "email": "conflict@gmail.com", "password": "pass1234"})
    unverified = client.post("/auth/register", json={"name": "Conflict", "email": "conflict@gmail.com", "password": "pass1234"})
    assert unverified.status_code == 201
    assert "x-error-code" not in unverified.headers

    from models import User
    db = db_session()
    db.query(User).filter_by(email="conflict@gmail.com").update({"is_verified": True})
    db.commit()
    db.close()
    verified = client.post("/auth/register", json={"name": "Conflict", "email": "conflict@gmail.com", "password": "pass1234"})
    assert verified.status_code == 409
    assert verified.headers["x-error-code"] == "verified"


def test_papers_endpoint_supports_limit_and_offset(client, fake_drive_tree, verified_user_token, monkeypatch):
    import routers.drive as drive_router

    docs = [
        {"id": f"pdf-{index}", "name": f"Paper {index}.pdf", "mimeType": "application/pdf", "category": "Class", "size": "10"}
        for index in range(3)
    ]
    monkeypatch.setattr(drive_router, "list_files_recursive", lambda *_args, **_kwargs: docs)
    response = client.get("/drive/papers?section=papers&limit=1&offset=1", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == ["pdf-1"]
    assert response.headers["x-total-count"] == "3"


def test_papers_total_count_covers_both_sources_and_category_filters(
    client, verified_user_token, monkeypatch
):
    import routers.drive as drive_router

    # This is the combined Google + Drime result set before server pagination.
    combined = [
        {"id": "google-1", "name": "Primary Paper 1.pdf", "mimeType": "application/pdf", "category": "Standard 8"},
        {"id": "drime-1", "name": "Primary Paper 2.pdf", "mimeType": "application/pdf", "category": "Standard 8"},
        {"id": "google-2", "name": "Other Paper.pdf", "mimeType": "application/pdf", "category": "Standard 7"},
    ]
    monkeypatch.setattr(drive_router, "_list_section_files", lambda *_args, **_kwargs: combined)

    response = client.get(
        "/drive/papers?section=primary&category=Standard%208&limit=1&offset=0",
        headers=auth_headers(verified_user_token),
    )
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.headers["x-total-count"] == "2"


def test_drive_list_routes_are_not_rate_limited(client, verified_user_token, monkeypatch):
    """Browsing the shelves must never 429.

    Only the daily download allowances limit this app. List routes used to carry
    a 240/min budget; deleting it means a fast scroller, a retry storm or a
    shared school NAT has no ceiling to trip over at all.
    """
    import routers.drive as drive_router

    monkeypatch.setattr(drive_router, "_section_folder_id", lambda _section: "resolved-folder-id")
    monkeypatch.setattr(drive_router, "list_files_recursive", lambda *_a, **_kw: [])
    headers = auth_headers(verified_user_token)
    for _ in range(60):
        assert client.get("/drive/papers", headers=headers).status_code == 200
        assert client.get("/drive/categories", headers=headers).status_code == 200


def test_failed_send_refunds_the_daily_email_slot(db_session, monkeypatch):
    """H3/L-23: a failing SMTP must not spend the day's signup budget.

    The counter is charged before the send so two requests cannot both take the
    last slot, but a send that never happened has to give the slot back —
    otherwise a burst of failures locks out every real signup until midnight UTC.
    """
    import email_utils

    def failing_send(email, code):
        raise email_utils.EmailDeliveryError("smtp down")

    monkeypatch.setattr(email_utils, "send_code", failing_send)

    # Build the client *after* patching: the `client` fixture installs its own
    # no-op send_code, so requesting it as a fixture argument would undo this.
    from fastapi.testclient import TestClient
    import main
    from database import get_db

    def _override_get_db():
        db = db_session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = _override_get_db
    client = TestClient(main.app)

    from sqlalchemy import text as sql

    # Distinct addresses: a *second* register for an address that is already
    # pending is deliberately neutral (H5-1) and cannot report a send failure.
    for index in range(3):
        response = client.post(
            "/auth/register",
            json={"name": "Bounce", "email": f"bounce{index}@gmail.com", "password": "hunter22"},
        )
        assert response.status_code == 503, response.text
        assert response.headers["x-error-code"] == "email_delivery_failed"

    db = db_session()
    day = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).date().isoformat()
    count = db.execute(
        sql("SELECT count FROM email_send_counters WHERE day = :day"), {"day": day}
    ).scalar()
    db.close()
    main.app.dependency_overrides.clear()
    assert (count or 0) == 0, f"three failed sends left {count} slots spent"


def test_outgoing_email_from_uses_brand_display_name(monkeypatch):
    """Recipients must see the Study Malawi brand, not a bare personal Gmail.

    The address stays the authenticated SMTP account (Gmail rejects forged
    From addresses), but the display name is the brand students recognize.
    """
    import email_utils
    from config import settings

    captured = {}

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            captured["msg"] = msg

    monkeypatch.setattr(email_utils.smtplib, "SMTP", FakeSMTP)
    email_utils._send(
        "student@example.com", "Your Study Malawi verification code", "body"
    )
    assert captured["msg"]["From"] == f"Study Malawi <{settings.smtp_user}>"


def test_username_generation_treats_like_wildcards_as_literals(client, db_session):
    """L-17: `%`/`_` are legal in an email local part and are LIKE wildcards."""
    from models import User

    # Register a user whose local part would match the pattern `a_b` as a wildcard.
    client.post("/auth/register", json={"name": "Axb", "email": "axb@gmail.com", "password": "hunter22"})
    client.post("/auth/register", json={"name": "Underscore", "email": "a_b@gmail.com", "password": "hunter22"})

    db = db_session()
    names = {user.email: user.username for user in db.query(User).all()}
    db.close()
    # The literal `a_b` is free, so it must be taken as-is rather than being
    # bumped to `a_b2` because it wildcard-matched the unrelated `axb` account.
    assert names["a_b@gmail.com"] == "a_b"
    assert names["axb@gmail.com"] == "axb"


def test_expired_drive_tree_is_served_while_it_refreshes(monkeypatch):
    """M-12: one cold rebuild must not stall every section's listing.

    The tree cache is global with a 6-hour TTL. When it expired, every request
    queued behind a single lock while the whole tree was walked again — hundreds
    of sequential Drive calls — and uvicorn started shedding at
    limit_concurrency=50. An expired-but-recent cache is now served immediately
    while one background thread refreshes it.
    """
    import threading

    import drive_service
    from config import settings

    calls = {"n": 0}
    refreshed = threading.Event()

    def slow_children(_parent_id):
        calls["n"] += 1
        if calls["n"] > 1:
            refreshed.set()
        return [{"id": "f1", "name": "Paper.pdf", "mimeType": "application/pdf"}]

    monkeypatch.setattr(drive_service, "list_children", slow_children)
    monkeypatch.setattr(settings, "drive_cache_ttl_seconds", 1)
    drive_service.clear_cache()

    drive_service.list_files_recursive("root")          # cold walk
    time.sleep(1.2)                                     # TTL expired, inside the stale window

    started = time.monotonic()
    served = drive_service.list_files_recursive("root")  # must not block
    elapsed = time.monotonic() - started

    assert elapsed < 0.2, f"expired cache still waited {elapsed:.2f}s for the rebuild"
    assert len(served) == 1
    assert refreshed.wait(5), "no background refresh was started"
    # Exactly one extra walk, no matter how many requests hit the stale window.
    time.sleep(0.1)
    assert calls["n"] == 2


def _shelf_fixture(monkeypatch, names):
    import routers.drive as drive_router

    docs = [
        {"id": f"doc-{index}", "name": name, "mimeType": "application/pdf",
         "category": "Class", "size": str(100 + index)}
        for index, name in enumerate(names)
    ]
    monkeypatch.setattr(drive_router, "_list_section_files", lambda *_a, **_k: docs)
    return docs


def test_papers_are_sorted_before_pagination(client, verified_user_token, monkeypatch):
    """Sorting must happen before the offset slice, not after it.

    With ~1,000-file shelves the server used to slice an unordered list, so page
    1 could serve hash-named files while A-Z titles were still unserved further
    down. Ordering is now server-side and stable across pages.
    """
    # Deliberately unsorted, with the hash names and years mixed in early.
    _shelf_fixture(monkeypatch, [
        "1Bp DN-1Bp DN.pdf",
        "2020 MSCE Maths P1.pdf",
        "Biology Notes.pdf",
        "algebra form 2.pdf",
        "15a9d4-15a9d4.pdf",
        "Chemistry Paper 2.pdf",
    ])
    headers = auth_headers(verified_user_token)

    page = client.get("/drive/papers?section=papers&limit=100", headers=headers)
    assert page.status_code == 200
    names = [item["name"] for item in page.json()]
    # Letters A-Z first (case-insensitive, natural), then digit/hash names.
    assert names[:3] == ["algebra form 2.pdf", "Biology Notes.pdf", "Chemistry Paper 2.pdf"]
    # Among digit-leading names, order is natural/numeric (1 < 15 < 2020) --
    # the same comparison the frontend's localeCompare(numeric) makes.
    assert names[3:] == ["1Bp DN-1Bp DN.pdf", "15a9d4-15a9d4.pdf", "2020 MSCE Maths P1.pdf"]
    assert page.headers["x-total-count"] == "6"

    # Paging through one item at a time yields exactly the same order.
    paged = []
    for offset in range(6):
        batch = client.get(
            f"/drive/papers?section=papers&limit=1&offset={offset}", headers=headers
        ).json()
        paged.extend(item["name"] for item in batch)
    assert paged == names


def test_papers_natural_order_treats_digit_runs_as_numbers(client, verified_user_token, monkeypatch):
    """`Paper 2` must come before `Paper 10`, matching the frontend comparator."""
    _shelf_fixture(monkeypatch, [
        "Paper 10.pdf", "Paper 1.pdf", "Paper 2.pdf", "paper 3.pdf",
    ])
    names = [
        item["name"]
        for item in client.get(
            "/drive/papers?section=papers&limit=100", headers=auth_headers(verified_user_token)
        ).json()
    ]
    assert names == ["Paper 1.pdf", "Paper 2.pdf", "paper 3.pdf", "Paper 10.pdf"]


def test_papers_name_desc_keeps_letters_first(client, verified_user_token, monkeypatch):
    """Descending reverses the titles but hash names stay last, like the client."""
    _shelf_fixture(monkeypatch, [
        "Alpha.pdf", "Bravo.pdf", "1hash-1hash.pdf", "Charlie.pdf",
    ])
    names = [
        item["name"]
        for item in client.get(
            "/drive/papers?section=papers&sort=name-desc&limit=100",
            headers=auth_headers(verified_user_token),
        ).json()
    ]
    assert names == ["Charlie.pdf", "Bravo.pdf", "Alpha.pdf", "1hash-1hash.pdf"]


def test_papers_sort_param_is_validated(client, verified_user_token, monkeypatch):
    _shelf_fixture(monkeypatch, ["A.pdf"])
    response = client.get(
        "/drive/papers?section=papers&sort=bogus", headers=auth_headers(verified_user_token)
    )
    assert response.status_code == 422


def test_drive_walk_survives_a_folder_cycle(monkeypatch):
    """A shortcut pointing at an ancestor must not take the library down.

    Removing the depth cap removed the only accidental backstop: with no bound
    at all, a cyclic folder graph recursed until RecursionError, so *every*
    listing for that section failed. The visited-id set is the real bound.
    """
    import drive_service

    drive_service.clear_cache()
    children = {
        "root": [{"id": "A", "name": "A", "mimeType": "application/vnd.google-apps.folder"}],
        "A": [
            {"id": "B", "name": "B", "mimeType": "application/vnd.google-apps.folder"},
            {"id": "pdf-a", "name": "A Paper.pdf", "mimeType": "application/pdf"},
        ],
        "B": [
            # A shortcut/link that points back at the grandparent.
            {"id": "A", "name": "A again", "mimeType": "application/vnd.google-apps.folder"},
            {"id": "pdf-b", "name": "B Paper.pdf", "mimeType": "application/pdf"},
        ],
    }
    monkeypatch.setattr(drive_service, "list_children", lambda folder: list(children.get(folder, [])))
    files = drive_service.list_files_recursive("root", force_refresh=True)
    drive_service.clear_cache()

    assert sorted(f["id"] for f in files) == ["pdf-a", "pdf-b"]


def test_drive_shortcut_entries_are_skipped_not_listed(monkeypatch):
    """A shortcut is not downloadable, so it must not appear as a dead row."""
    import drive_service

    drive_service.clear_cache()
    children = {
        "root": [
            {"id": "sc-1", "name": "Shortcut.pdf", "mimeType": "application/vnd.google-apps.shortcut"},
            {"id": "pdf-1", "name": "Real.pdf", "mimeType": "application/pdf"},
        ],
    }
    monkeypatch.setattr(drive_service, "list_children", lambda folder: list(children.get(folder, [])))
    files = drive_service.list_files_recursive("root", force_refresh=True)
    drive_service.clear_cache()
    assert [f["id"] for f in files] == ["pdf-1"]


def test_broadcast_reuses_one_smtp_session_and_stops_at_daily_ceiling(db_session, monkeypatch):
    import email_utils
    from config import settings

    instances = []
    sent_msgs = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            instances.append(self)

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            sent_msgs.append(msg)

        def quit(self):
            pass

    monkeypatch.setattr(email_utils.smtplib, "SMTP", FakeSMTP)

    db = db_session()
    sent, failed, deferred = email_utils.send_broadcast(
        db, ["a@example.com", "b@example.com", "c@example.com"], "Update", "Body"
    )
    db.close()
    assert (sent, failed, deferred) == (3, 0, 0)
    assert len(instances) == 1
    assert all(m["From"] == f"Study Malawi <{settings.smtp_user}>" for m in sent_msgs)

    # At the daily ceiling nothing is attempted and everyone is deferred.
    monkeypatch.setattr(settings, "email_daily_limit", 0)
    db = db_session()
    sent, failed, deferred = email_utils.send_broadcast(
        db, ["a@example.com"], "Update", "Body"
    )
    db.close()
    assert (sent, failed, deferred) == (0, 0, 1)
    assert len(instances) == 1


def test_broadcast_with_image_sends_html_and_inline_image(db_session, monkeypatch):
    import email_utils

    sent_msgs = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            sent_msgs.append(msg)

        def quit(self):
            pass

    monkeypatch.setattr(email_utils.smtplib, "SMTP", FakeSMTP)
    db = db_session()
    sent, failed, deferred = email_utils.send_broadcast(
        db,
        ["a@example.com"],
        "New book",
        "We added a book.\n\nHappy reading!",
        image=(b"\x89PNG\r\n\x1a\nxyz", "cover.png", "image/png"),
    )
    db.close()
    assert (sent, failed, deferred) == (1, 0, 0)
    parts = list(sent_msgs[0].walk())
    types = [part.get_content_type() for part in parts]
    assert "image/png" in types
    assert "text/html" in types
    assert "text/plain" in types
    html_part = next(part for part in parts if part.get_content_type() == "text/html")
    assert "cid:announcement-image" in html_part.get_content()


def test_drive_health_reports_each_source_separately(client, verified_user_token, monkeypatch):
    import config
    import drime_service
    import routers.drive as drive_router

    monkeypatch.setattr(drive_router, "list_children", lambda _root: [])
    monkeypatch.setattr(config.settings, "drime_api_key", "test-drime-key")
    monkeypatch.setattr(
        drime_service,
        "_list_children",
        lambda root: [
            {"id": 1, "name": "Books", "is_folder": True},
            {"id": 2, "name": "Random Dump", "is_folder": True},
            {"id": 3, "name": "some file.pdf", "is_folder": False},
        ],
    )
    monkeypatch.setattr(
        drime_service,
        "list_section_files",
        lambda section, force_refresh=False: [{"id": "x"}] if section == "books" else [],
    )

    body = client.get("/drive/health", headers=auth_headers(verified_user_token)).json()
    assert body["sources"]["google"]["connected"] is True
    assert body["sources"]["google"]["missing_sections"] == body["missing_sections"]
    drime = body["sources"]["drime"]
    assert drime["configured"] is True
    assert drime["connected"] is True
    assert drime["root_folders"] == ["Books", "Random Dump"]
    assert drime["counts_by_section"] == {
        "papers": 0, "primary": 0, "books": 1, "notes": 0, "marking-keys": 0,
    }


def test_drive_health_google_outage_no_longer_hides_drime(client, verified_user_token, monkeypatch):
    """A dead Google Drive must report google-down + drime-up, not a bare 502."""
    import config
    import drime_service
    import routers.drive as drive_router

    def boom(_root):
        raise RuntimeError("drive down")

    monkeypatch.setattr(drive_router, "list_children", boom)
    monkeypatch.setattr(config.settings, "drime_api_key", "test-drime-key")
    monkeypatch.setattr(drime_service, "_list_children", lambda root: [])
    monkeypatch.setattr(
        drime_service, "list_section_files", lambda section, force_refresh=False: []
    )

    response = client.get("/drive/health", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    body = response.json()
    assert body["connected"] is False
    assert body["sources"]["google"]["connected"] is False
    assert body["sources"]["drime"]["connected"] is True
