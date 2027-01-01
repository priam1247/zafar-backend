import base64
import hashlib
import hmac
import json
import os
import struct
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from conftest import auth_headers
from jose import jwt


def _code(secret, now=None):
    step = int((time.time() if now is None else now) // 30)
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


def _make_user(db_session, *, email, role=None, verified=True, suspended=False, totp=False):
    from admin_security import encrypt_totp_secret, new_totp_secret
    from auth import hash_password
    from models import User

    db = db_session()
    secret = new_totp_secret() if totp else None
    user = User(
        email=email,
        username=email.split("@", 1)[0],
        name=email.split("@", 1)[0].title(),
        hashed_password=hash_password("strong-password"),
        is_verified=verified,
        role=role,
        suspended=suspended,
        signup_method="email",
        admin_totp_secret=encrypt_totp_secret(secret) if secret else None,
        admin_totp_enabled=totp,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    user_id = user.id
    db.close()
    return user_id, secret


def _token(user_id, db_session, *, mfa=False):
    from auth import create_access_token
    from models import User

    db = db_session()
    token = create_access_token(db.query(User).filter_by(id=user_id).one(), mfa_verified=mfa)
    db.close()
    return token


def test_admin_requires_admin_role_and_enforces_viewer_scope(client, db_session):
    student_id, _ = _make_user(db_session, email="student-admin-test@gmail.com")
    viewer_id, _ = _make_user(db_session, email="viewer-admin-test@gmail.com", role="viewer")
    assert client.get("/admin/whoami", headers=auth_headers(_token(student_id, db_session))).status_code == 403
    headers = auth_headers(_token(viewer_id, db_session))
    assert client.get("/admin/whoami", headers=headers).json()["role"] == "viewer"
    assert client.get("/admin/overview", headers=headers).status_code == 200
    denied = client.get("/admin/users", headers=headers)
    assert denied.status_code == 403
    assert denied.headers["x-error-code"] == "admin_forbidden"


def test_owner_users_search_returns_real_rows_and_total(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-users@gmail.com", role="owner", totp=True)
    target_id, _ = _make_user(db_session, email="amina.real@gmail.com")
    db = db_session()
    from models import DownloadLog
    db.add(DownloadLog(user_id=target_id, file_id="real-file", file_name="Actual.pdf", category="paper", confirmed=True))
    db.commit()
    db.close()
    response = client.get("/admin/users?q=amina&limit=10&offset=0", headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert response.status_code == 200
    assert response.headers["x-total-count"] == "1"
    assert response.json()[0]["email"] == "amina.real@gmail.com"
    assert response.json()[0]["downloads"] == 1
    assert response.json()[0]["signup_method"] == "email"


def test_role_management_matches_frontend_conflict_codes_and_audits_success(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-role-admin@gmail.com", role="owner", totp=True)
    target_id, _ = _make_user(db_session, email="target-role-admin@gmail.com")
    suspended_id, _ = _make_user(
        db_session, email="suspended-role-admin@gmail.com", role="viewer", suspended=True, totp=True,
    )
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    missing_totp = client.patch(f"/admin/users/{target_id}", json={"role": "owner"}, headers=headers)
    assert missing_totp.status_code == 409
    assert missing_totp.headers["x-error-code"] == "owner_mfa_not_enrolled"

    suspended = client.patch(f"/admin/users/{suspended_id}", json={"role": "owner"}, headers=headers)
    assert suspended.status_code == 409
    assert suspended.headers["x-error-code"] == "owner_account_suspended"

    last_owner = client.patch(f"/admin/users/{owner_id}", json={"role": "editor"}, headers=headers)
    assert last_owner.status_code == 409
    assert last_owner.headers["x-error-code"] == "last_owner"

    other_owner_id, _ = _make_user(db_session, email="other-role-owner@gmail.com", role="owner", totp=True)
    self_change = client.patch(f"/admin/users/{owner_id}", json={"role": "viewer"}, headers=headers)
    assert self_change.status_code == 409
    assert self_change.headers["x-error-code"] == "self_role_change"

    changed = client.patch(f"/admin/users/{target_id}", json={"role": "editor"}, headers=headers)
    assert changed.status_code == 200
    assert changed.json()["role"] == "editor"
    audit = client.get("/admin/audit?limit=50", headers=headers)
    assert any(
        row["action"] == "user.role" and row["target"] == str(target_id)
        and json.loads(row["detail"]) == {"from": None, "to": "editor"}
        for row in audit.json()
    )
    # The second owner remains unchanged and access is still role-scoped.
    assert client.get("/admin/whoami", headers=auth_headers(_token(other_owner_id, db_session, mfa=True))).status_code == 200


def test_sqlite_role_change_guard_survives_a_concurrent_owner_demotion(client, db_session, monkeypatch):
    """AD-1: the last-owner check and the role write must be one atomic step.

    `_keep_last_owner` is only a fast-path check (see its docstring: SQLite
    ignores row locks), so the SQLite branch needs the same guarded UPDATE
    the D1 branch already had. Simulate the race deterministically: the
    pre-check passes while two owners exist, a concurrent request demotes
    the *actor* owner in between, and the guarded UPDATE must then refuse —
    otherwise both requests demote an owner and the site ends with none.
    """
    import routers.admin as admin_router
    from sqlalchemy import text

    from models import AdminAuditLog, User

    owner_id, _ = _make_user(db_session, email="race-actor-owner@gmail.com", role="owner", totp=True)
    target_id, _ = _make_user(db_session, email="race-target-owner@gmail.com", role="owner", totp=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    def _concurrent_demotion(db, target, *, deleting=False):
        # The other owner's request lands after our check, before our write.
        db.execute(text("UPDATE users SET role = 'editor' WHERE id = :id"), {"id": owner_id})
        db.commit()
        db.expire_all()

    monkeypatch.setattr(admin_router, "_keep_last_owner", _concurrent_demotion)

    resp = client.patch(f"/admin/users/{target_id}", json={"role": "editor"}, headers=headers)
    assert resp.status_code == 409
    assert resp.headers["x-error-code"] == "last_owner"

    db = db_session()
    assert db.query(User).filter_by(id=target_id).one().role == "owner"
    assert db.query(User).filter_by(id=owner_id).one().role == "editor"
    assert db.query(AdminAuditLog).filter_by(action="user.role", target=str(target_id)).count() == 0
    db.close()


def test_suspend_mutation_is_immediate_and_audited(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-suspend@gmail.com", role="owner", totp=True)
    target_id, _ = _make_user(db_session, email="target-suspend@gmail.com")
    token = _token(owner_id, db_session, mfa=True)
    response = client.post(f"/admin/users/{target_id}/suspend", json={"suspended": True, "reason": "verified report"}, headers=auth_headers(token))
    assert response.status_code == 200
    assert response.json()["suspended"] is True
    denied = client.get("/auth/me", headers=auth_headers(_token(target_id, db_session)))
    assert denied.status_code == 403
    assert denied.headers["x-error-code"] == "user_suspended"
    audit = client.get("/admin/audit?limit=50", headers=auth_headers(token))
    assert any(row["action"] == "user.suspend" and row["target"] == str(target_id) for row in audit.json())


def test_owner_cannot_suspend_or_delete_own_session(client, db_session):
    owner_id, _ = _make_user(db_session, email="only-owner@gmail.com", role="owner", totp=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))
    suspend = client.post(f"/admin/users/{owner_id}/suspend", json={"suspended": True}, headers=headers)
    assert suspend.status_code == 409
    assert suspend.headers["x-error-code"] == "self_suspend"
    delete = client.delete(f"/admin/users/{owner_id}", headers=headers)
    assert delete.status_code == 409
    assert delete.headers["x-error-code"] == "self_delete"


def test_admin_settings_are_persisted_and_change_live_quota(client, db_session, fake_drive_tree):
    owner_id, _ = _make_user(db_session, email="owner-settings@gmail.com", role="owner", totp=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))
    response = client.patch("/admin/settings", json={
        "announcement": "New papers added", "maintenance": True,
        "featured": ["file-1"], "limits": {"papers": 7},
    }, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["announcement"] == "New papers added"
    assert body["maintenance"] is True
    assert body["featured"] == ["file-1"]
    assert body["limits"]["papers"] == 7
    assert client.get("/auth/quota", headers=headers).json()["papers_limit"] == 7
    assert client.get("/site-config").json() == {
        "announcement": "New papers added", "maintenance": True, "featured": ["file-1"],
    }


def test_featured_setting_rejects_ids_not_in_live_library(client, db_session, fake_drive_tree):
    owner_id, _ = _make_user(db_session, email="owner-featured@gmail.com", role="owner", totp=True)
    response = client.patch("/admin/settings", json={"featured": ["fabricated-id"]},
                            headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert response.status_code == 422
    assert response.headers["x-error-code"] == "admin_featured_file_missing"


def test_overview_counts_real_rows_zero_fills_days_and_omits_unknown_subjects(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-overview@gmail.com", role="owner", totp=True)
    db = db_session()
    from models import DownloadLog, SearchLog, User
    today = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
    user = User(email="real-student@gmail.com", username="real-student", name="Real Student", hashed_password="x",
                is_verified=True, created_at=today, signup_method="google")
    db.add(user)
    db.commit()
    db.refresh(user)
    db.add(DownloadLog(user_id=user.id, file_id="real-paper", file_name="MSCE Mathematics 2024.pdf",
                       category="paper", downloaded_at=today, confirmed=True))
    db.add(SearchLog(q="missing biology 2030", results=0, section="papers", at=today))
    db.commit()
    db.close()
    response = client.get("/admin/overview?days=3", headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert response.status_code == 200
    body = response.json()
    assert body["users"]["total"] == 2
    assert body["users"]["verified"] == 2
    assert body["downloads"]["today"] == 1
    assert len(body["daily"]) == 3
    assert sum(day["downloads"] for day in body["daily"]) == 1
    assert body["top_files"] == [{"id": "real-paper", "name": "MSCE Mathematics 2024.pdf", "section": "papers", "downloads": 1}]
    assert body["zero_result_searches"] == [{"q": "missing biology 2030", "count": 1}]
    assert "top_subjects" not in body


def test_student_request_submission_enters_the_real_admin_queue(client, db_session, verified_user_token):
    owner_id, _ = _make_user(db_session, email="owner-intake@gmail.com", role="owner", totp=True)
    submitted = client.post(
        "/requests",
        json={"section": "primary", "title": "  Standard 8 science  ", "note": " Please add term two."},
        headers=auth_headers(verified_user_token),
    )
    assert submitted.status_code == 201
    assert submitted.headers["cache-control"] == "no-store"
    assert submitted.json()["title"] == "Standard 8 science"
    assert submitted.json()["status"] == "open"

    queued = client.get("/admin/requests?status=open", headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert len(queued.json()) == 1
    assert queued.json()[0]["email"] == "student@gmail.com"
    assert queued.json()[0]["section"] == "primary"


def test_student_report_requires_a_real_library_file_and_uses_catalogue_name(
    client, db_session, fake_drive_tree, verified_user_token,
):
    owner_id, _ = _make_user(db_session, email="owner-report-intake@gmail.com", role="owner", totp=True)
    spoofed = client.post(
        "/reports", json={"file_id": "file-1", "reason": "broken download", "file_name": "Fake.pdf"},
        headers=auth_headers(verified_user_token),
    )
    assert spoofed.status_code == 422

    missing = client.post(
        "/reports", json={"file_id": "invented-file", "reason": "broken"},
        headers=auth_headers(verified_user_token),
    )
    assert missing.status_code == 404
    assert missing.headers["x-error-code"] == "report_file_missing"

    submitted = client.post(
        "/reports", json={"file_id": "file-1", "reason": "broken download", "note": "  Link gives an error.  "},
        headers=auth_headers(verified_user_token),
    )
    assert submitted.status_code == 201
    assert submitted.headers["cache-control"] == "no-store"
    assert submitted.json()["file_name"] == "Paper One.pdf"
    assert submitted.json()["note"] == "Link gives an error."

    queued = client.get("/admin/reports?status=open", headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert len(queued.json()) == 1
    assert queued.json()[0]["email"] == "student@gmail.com"
    assert queued.json()[0]["file_name"] == "Paper One.pdf"


def test_student_intake_is_not_rate_limited(client, db_session, verified_user_token):
    """Support requests carry no rate cap: only the daily download allowances do.

    A 3-per-10-minutes cap here locked students out of reporting the very files
    that were failing to download.
    """
    headers = auth_headers(verified_user_token)
    for index in range(8):
        response = client.post(
            "/requests", json={"section": "papers", "title": f"Missing paper {index}"}, headers=headers,
        )
        assert response.status_code == 201

    other_id, _ = _make_user(db_session, email="other-student-intake@gmail.com")
    other_response = client.post(
        "/requests", json={"section": "papers", "title": "Another student's request"},
        headers=auth_headers(_token(other_id, db_session)),
    )
    assert other_response.status_code == 201


def test_editor_can_resolve_real_request_and_report(client, db_session):
    editor_id, _ = _make_user(db_session, email="editor-queue@gmail.com", role="editor")
    db = db_session()
    from models import AdminReport, AdminRequest
    req = AdminRequest(email="student@gmail.com", section="papers", title="Missing 2028 paper", note="Real report")
    report = AdminReport(email="student@gmail.com", file_id="file123", file_name="Broken.pdf", reason="404")
    db.add_all([req, report])
    db.commit()
    req_id, report_id = req.id, report.id
    db.close()
    headers = auth_headers(_token(editor_id, db_session))
    assert client.get("/admin/requests?status=open", headers=headers).json()[0]["title"] == "Missing 2028 paper"
    assert client.patch(f"/admin/requests/{req_id}", json={"status": "done"}, headers=headers).json()["status"] == "done"
    assert client.patch(f"/admin/reports/{report_id}", json={"status": "resolved"}, headers=headers).json()["status"] == "resolved"
    assert client.get("/admin/settings", headers=headers).status_code == 403


def test_noninteractive_cli_reenrolls_owner_for_hosted_console(client, db_session, monkeypatch, capsys):
    owner_id, _ = _make_user(db_session, email="owner-console@gmail.com", role="owner", totp=True)
    import scripts.make_owner as owner_cli
    from admin_security import decrypt_totp_secret

    monkeypatch.setattr(owner_cli, "SessionLocal", db_session)
    monkeypatch.setattr(
        "sys.argv",
        ["make_owner", "--enroll", "--non-interactive", "owner-console@gmail.com"],
    )
    monkeypatch.setattr("builtins.input", lambda *_: (_ for _ in ()).throw(AssertionError("must not prompt")))
    owner_cli.main()
    output = capsys.readouterr().out
    assert "saved without interactive verification" in output

    db = db_session()
    from models import AdminAuditLog, User
    owner = db.query(User).filter_by(id=owner_id).one()
    assert owner.role == "owner"
    assert owner.admin_totp_enabled is True
    secret = decrypt_totp_secret(owner.admin_totp_secret)
    # M-16: the seed must never reach stdout, which hosted consoles and CI retain.
    assert secret not in output
    assert "Enrollment written to:" in output
    enrollment_path = output.split("Enrollment written to:", 1)[1].split()[0]
    assert os.path.exists(enrollment_path)
    assert oct(os.stat(enrollment_path).st_mode & 0o777) == "0o600"
    with open(enrollment_path) as stream:
        written = stream.read()
    assert secret in written
    os.unlink(enrollment_path)
    assert db.query(AdminAuditLog).filter_by(action="admin.totp_enroll", target=str(owner_id)).count() == 1
    db.close()

    login = client.post(
        "/auth/login",
        data={"email": "owner-console@gmail.com", "password": "strong-password", "totp_code": _code(secret)},
    )
    assert login.status_code == 200


def test_owner_login_requires_fresh_non_reused_totp(client, db_session):
    owner_id, secret = _make_user(db_session, email="owner-mfa@gmail.com", role="owner", totp=True)
    password = "strong-password"
    missing = client.post("/auth/login", data={"email": "owner-mfa@gmail.com", "password": password})
    assert missing.status_code == 401
    assert missing.headers["x-error-code"] == "admin_totp_required"
    code = _code(secret)
    login = client.post("/auth/login", data={"email": "owner-mfa@gmail.com", "password": password, "totp_code": code})
    assert login.status_code == 200
    claims = jwt.decode(login.json()["access_token"], "test-secret-do-not-use-in-prod", algorithms=["HS256"])
    assert claims["mfa"] is True
    replay = client.post("/auth/login", data={"email": "owner-mfa@gmail.com", "password": password, "totp_code": code})
    assert replay.status_code == 401
    assert replay.headers["x-error-code"] == "admin_totp_required"


def test_owner_export_uses_expiring_signed_link_and_sanitizes_csv(client, db_session, monkeypatch):
    # Export links must be HTTPS (they carry every user's PII), so the origin is
    # configuration rather than whatever scheme the peer happened to use.
    from config import settings
    monkeypatch.setattr(settings, "public_base_url", "https://api.example.test")

    owner_id, _ = _make_user(db_session, email="owner-export@gmail.com", role="owner", totp=True)
    _make_user(db_session, email='=HYPERLINK("bad")@gmail.com')
    headers = auth_headers(_token(owner_id, db_session, mfa=True))
    created = client.post("/admin/export/users", json={}, headers=headers)
    assert created.status_code == 200
    raw_url = created.json()["url"]
    assert raw_url.startswith("https://api.example.test/"), raw_url
    data = urlsplit(raw_url)
    exported = client.get(data.path + "?" + data.query)
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "'=HYPERLINK" in exported.text
    assert "Authorization" not in data.query
    tampered = client.get(data.path + "?" + data.query.replace("kind=users", "kind=files"))
    assert tampered.status_code == 403
    audit = client.get("/admin/audit", headers=headers)
    assert any(row["action"] == "export.create" for row in audit.json())


def test_admin_no_store_and_noindex_headers(client, db_session):
    viewer_id, _ = _make_user(db_session, email="viewer-headers@gmail.com", role="viewer")
    response = client.get("/admin/whoami", headers=auth_headers(_token(viewer_id, db_session)))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-robots-tag"] == "noindex, nofollow"


def test_settings_explicit_nulls_are_coerced_or_refused(client, db_session):
    """DB04: announcement null clears (never NULL into the NOT NULL column
    on the D1 path); maintenance null is refused rather than coerced to False."""
    owner_id, _ = _make_user(db_session, email="owner-nulls@gmail.com", role="owner", totp=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    resp = client.patch("/admin/settings", json={"announcement": None}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["announcement"] == ""

    resp = client.patch("/admin/settings", json={"maintenance": None}, headers=headers)
    assert resp.status_code == 422, resp.text


def test_successful_search_is_not_recorded(client, db_session, fake_drive_tree, verified_user_token):
    """LB01: only zero-result searches are recorded, as the privacy notice says."""
    response = client.get("/drive/papers?section=papers&q=paper", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    assert response.json()  # "Paper One.pdf" matched
    from models import SearchLog
    db = db_session()
    assert db.query(SearchLog).count() == 0
    db.close()


def test_zero_result_search_is_recorded_from_real_drive_response(client, db_session, fake_drive_tree, verified_user_token):
    response = client.get("/drive/papers?section=papers&q=missing+biology+2031", headers=auth_headers(verified_user_token))
    assert response.status_code == 200
    assert response.json() == []
    from models import SearchLog
    db = db_session()
    entry = db.query(SearchLog).filter_by(q="missing biology 2031").one()
    assert entry.results == 0
    assert entry.section == "papers"
    db.close()


def test_ops_omits_metrics_without_a_configured_real_source(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-ops@gmail.com", role="owner", totp=True)
    response = client.get("/admin/ops", headers=auth_headers(_token(owner_id, db_session, mfa=True)))
    assert response.status_code == 200
    data = response.json()
    assert data["db"]["kind"] == "sqlite"
    assert isinstance(data["errors_today"], int)
    assert "storage" not in data
    assert "backups" not in data


def test_repeated_searches_are_collapsed_not_re_inserted(
    client, db_session, fake_drive_tree, verified_user_token,
):
    """M-2: a per-keystroke search box must not cost one INSERT per poll."""
    from models import SearchLog

    for _ in range(5):
        response = client.get(
            "/drive/papers?section=papers&q=missing+biology+2031",
            headers=auth_headers(verified_user_token),
        )
        assert response.status_code == 200

    db = db_session()
    rows = db.query(SearchLog).filter_by(q="missing biology 2031").all()
    assert len(rows) == 1, "repeat searches must update the existing row"
    assert rows[0].count == 5
    db.close()

    owner_id, _ = _make_user(db_session, email="owner-repeat@gmail.com", role="owner", totp=True)
    body = client.get("/admin/overview", headers=auth_headers(_token(owner_id, db_session, mfa=True))).json()
    # The admin view still ranks the term, with the collapsed repeat count.
    assert body["zero_result_searches"] == [{"q": "missing biology 2031", "count": 5}]


def test_delete_guard_is_atomic_across_real_connections(tmp_path):
    """M-13: `with_for_update()` is a no-op on SQLite, so the *statement* must
    carry the guard. Two connections race to delete each other; one must lose.

    Uses a file-backed SQLite database because the in-memory test engine uses a
    StaticPool — one shared connection — which would serialise the two writers
    and make any implementation look safe.
    """
    import threading

    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    import models
    from routers.admin import _owner_guard

    engine = create_engine(f"sqlite:///{tmp_path/'owners.db'}", connect_args={"timeout": 30})
    models.Base.metadata.create_all(bind=engine)
    with Session(engine) as setup:
        setup.add_all([
            models.User(email="owner-a@gmail.com", username="a", name="A",
                        hashed_password="x", is_verified=True, role="owner", suspended=False),
            models.User(email="owner-b@gmail.com", username="b", name="B",
                        hashed_password="x", is_verified=True, role="owner", suspended=False),
        ])
        setup.commit()
        ids = [row.id for row in setup.query(models.User).order_by(models.User.id)]

    delete_sql = text(f"DELETE FROM users WHERE id = :id AND {_owner_guard(':guard')}")
    results: list[int] = []
    barrier = threading.Barrier(2)

    def remove(victim):
        with Session(engine) as session:
            barrier.wait()
            deleted = session.execute(delete_sql, {"id": victim, "guard": 1}).rowcount
            session.commit()
            results.append(int(deleted))

    threads = [threading.Thread(target=remove, args=(i,)) for i in ids]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    with Session(engine) as check:
        survivors = check.query(models.User).filter_by(role="owner", suspended=False).count()
    engine.dispose()
    assert survivors == 1, f"guard allowed zero active owners: deleted={results}"
    assert sorted(results) == [0, 1]


def test_export_links_are_not_signed_with_the_download_worker_key(client, db_session, monkeypatch):
    """L-22: the download Worker must not be able to mint admin PII exports."""
    import hashlib
    import hmac
    from urllib.parse import parse_qs, urlsplit

    from config import settings

    monkeypatch.setattr(settings, "public_base_url", "https://api.example.test")
    owner_id, _ = _make_user(db_session, email="owner-sig@gmail.com", role="owner", totp=True)
    token = _token(owner_id, db_session, mfa=True)
    response = client.post("/admin/export/users", headers=auth_headers(token))
    assert response.status_code == 200, response.text
    issued = response.json()
    query = parse_qs(urlsplit(issued["url"]).query)

    # Re-sign the very same claim with the secret the Worker holds.
    worker_key = settings.download_signing_secret.encode()
    message = f"admin-export-v1:users:{query['exp'][0]}:{query['nonce'][0]}".encode()
    worker_sig = hmac.new(worker_key, message, hashlib.sha256).hexdigest()
    assert worker_sig != query["sig"][0]

    forged = client.get(
        "/admin/export-download",
        params={"kind": "users", "exp": query["exp"][0], "nonce": query["nonce"][0], "sig": worker_sig},
    )
    assert forged.status_code == 403
    assert forged.headers["x-error-code"] == "admin_export_invalid"


def test_activity_sampling_does_not_write_on_every_request(client, db_session, fake_drive_tree, verified_user_token, monkeypatch):
    """M-10: `last_active_at` must not cost a D1 write per user per minute.

    100 active students x 1 write/minute was up to 144k rows/day against a
    100k/day free-tier limit, before any download or signup was counted.
    """
    from datetime import timedelta

    import rate_limit
    from models import User

    monkeypatch.setattr(rate_limit, "enforce_rate_limit", lambda *a, **k: None)

    db = db_session()
    user = db.query(User).filter_by(email="student@gmail.com").one()
    user.last_active_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.commit()
    marker = user.last_active_at
    db.close()

    for _ in range(3):
        assert client.get("/drive/papers?section=papers", headers=auth_headers(verified_user_token)).status_code == 200

    db = db_session()
    user = db.query(User).filter_by(email="student@gmail.com").one()
    # 5 minutes of activity is inside the sampling window: no write.
    assert user.last_active_at == marker
    db.close()

    # Past the window it does record, so "last seen" stays meaningful.
    db = db_session()
    user = db.query(User).filter_by(email="student@gmail.com").one()
    user.last_active_at = datetime.now(timezone.utc) - timedelta(minutes=45)
    db.commit()
    db.close()
    client.get("/drive/papers?section=papers", headers=auth_headers(verified_user_token))
    db = db_session()
    user = db.query(User).filter_by(email="student@gmail.com").one()
    assert (datetime.now(timezone.utc).replace(tzinfo=None) - user.last_active_at.replace(tzinfo=None)).total_seconds() < 120
    db.close()


def test_owner_can_broadcast_email_to_active_users(client, db_session, monkeypatch):
    import routers.admin as admin_router
    from models import AdminAuditLog

    owner_id, _ = _make_user(db_session, email="owner-broadcast@gmail.com", role="owner", totp=True)
    _make_user(db_session, email="student-broadcast@gmail.com")
    _make_user(db_session, email="suspended-broadcast@gmail.com", suspended=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    captured = {}

    def fake_broadcast(db, recipients, subject, body, image=None):
        captured.update(recipients=list(recipients), subject=subject, body=body, image=image)
        return (len(recipients), 0, 0)

    monkeypatch.setattr(admin_router, "send_broadcast", fake_broadcast)
    response = client.post(
        "/admin/email-broadcast",
        json={"subject": "Downloads are fixed", "body": "Good news, everyone."},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"recipients": 1, "sent": 1, "failed": 0, "deferred": 0}
    # Only active students: not the suspended account, not the sender.
    assert captured["recipients"] == ["student-broadcast@gmail.com"]
    assert captured["subject"] == "Downloads are fixed"
    assert captured["image"] is None

    db = db_session()
    row = db.query(AdminAuditLog).filter_by(action="email.broadcast").one()
    assert row.actor_user_id == owner_id
    db.close()


def test_email_broadcast_is_owner_only_and_validated(client, db_session, monkeypatch):
    import routers.admin as admin_router

    owner_id, _ = _make_user(db_session, email="owner-broadcast2@gmail.com", role="owner", totp=True)
    viewer_id, _ = _make_user(db_session, email="viewer-broadcast@gmail.com", role="viewer")
    monkeypatch.setattr(admin_router, "send_broadcast", lambda *args: (0, 0, 0))

    denied = client.post(
        "/admin/email-broadcast",
        json={"subject": "Hi", "body": "Body"},
        headers=auth_headers(_token(viewer_id, db_session)),
    )
    assert denied.status_code == 403
    assert denied.headers["x-error-code"] == "admin_forbidden"

    headers = auth_headers(_token(owner_id, db_session, mfa=True))
    for payload in (
        {"subject": "   ", "body": "Body"},
        {"subject": "Hello\nBcc: victim@example.com", "body": "Body"},
        {"subject": "Hi", "body": "   "},
    ):
        response = client.post("/admin/email-broadcast", json=payload, headers=headers)
        assert response.status_code == 422, payload


_PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"0" * 64


def _upload_image(client, headers, data=None, filename="cover.png", content_type="image/png"):
    return client.post(
        "/admin/broadcast-image",
        files={"file": (filename, _PNG_BYTES if data is None else data, content_type)},
        headers=headers,
    )


def test_owner_uploads_and_previews_broadcast_image(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-image@gmail.com", role="owner", totp=True)
    viewer_id, _ = _make_user(db_session, email="viewer-image@gmail.com", role="viewer")
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    denied = _upload_image(client, auth_headers(_token(viewer_id, db_session)))
    assert denied.status_code == 403
    assert denied.headers["x-error-code"] == "admin_forbidden"

    uploaded = _upload_image(client, headers)
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["content_type"] == "image/png"
    assert uploaded.json()["size_bytes"] == len(_PNG_BYTES)
    image_id = uploaded.json()["id"]

    preview = client.get(f"/admin/broadcast-image/{image_id}", headers=headers)
    assert preview.status_code == 200
    assert preview.content == _PNG_BYTES
    assert preview.headers["content-type"].startswith("image/png")

    missing = client.get("/admin/broadcast-image/999999", headers=headers)
    assert missing.status_code == 404
    assert missing.headers["x-error-code"] == "broadcast_image_missing"


def test_broadcast_image_upload_rejects_bad_or_oversized_files(client, db_session):
    owner_id, _ = _make_user(db_session, email="owner-image2@gmail.com", role="owner", totp=True)
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    wrong_type = _upload_image(
        client, headers, data=b"hello", filename="notes.txt", content_type="text/plain"
    )
    assert wrong_type.status_code == 422
    assert wrong_type.headers["x-error-code"] == "invalid_image"

    spoofed = _upload_image(
        client, headers, data=b"not a png at all", filename="fake.png", content_type="image/png"
    )
    assert spoofed.status_code == 422
    assert spoofed.headers["x-error-code"] == "invalid_image"

    oversized = _upload_image(
        client,
        headers,
        data=_PNG_BYTES + b"x" * 1_000_001,
        filename="big.png",
        content_type="image/png",
    )
    assert oversized.status_code == 413
    assert oversized.headers["x-error-code"] == "image_too_large"


def test_broadcast_embeds_uploaded_image(client, db_session, monkeypatch):
    import routers.admin as admin_router

    owner_id, _ = _make_user(db_session, email="owner-image3@gmail.com", role="owner", totp=True)
    _make_user(db_session, email="student-image@gmail.com")
    headers = auth_headers(_token(owner_id, db_session, mfa=True))
    image_id = _upload_image(client, headers).json()["id"]

    captured = {}

    def fake_broadcast(db, recipients, subject, body, image=None):
        captured.update(body=body, image=image)
        return (len(recipients), 0, 0)

    monkeypatch.setattr(admin_router, "send_broadcast", fake_broadcast)
    response = client.post(
        "/admin/email-broadcast",
        json={"subject": "New book", "body": "We added a book.", "image_id": image_id},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    data, filename, content_type = captured["image"]
    assert data == _PNG_BYTES
    assert filename == "cover.png"
    assert content_type == "image/png"

    missing = client.post(
        "/admin/email-broadcast",
        json={"subject": "X", "body": "Y", "image_id": 999999},
        headers=headers,
    )
    assert missing.status_code == 404
    assert missing.headers["x-error-code"] == "broadcast_image_missing"


def test_broadcast_announces_library_file_with_thumbnail(client, db_session, monkeypatch):
    import routers.admin as admin_router

    owner_id, _ = _make_user(db_session, email="owner-fileannounce@gmail.com", role="owner", totp=True)
    _make_user(db_session, email="student-fileannounce@gmail.com")
    headers = auth_headers(_token(owner_id, db_session, mfa=True))

    monkeypatch.setattr(
        admin_router,
        "_resolve_thumbnail_file",
        lambda file_id, section: (
            {"name": "Biology 2023.pdf", "mimeType": "application/pdf"},
            "papers",
        ),
    )
    monkeypatch.setattr(
        admin_router, "get_thumbnail", lambda file_id, meta: (b"JPEGDATA", "etag-1")
    )

    captured = {}

    def fake_broadcast(db, recipients, subject, body, image=None):
        captured.update(body=body, image=image)
        return (len(recipients), 0, 0)

    monkeypatch.setattr(admin_router, "send_broadcast", fake_broadcast)
    response = client.post(
        "/admin/email-broadcast",
        json={
            "subject": "New arrival",
            "body": "Fresh off the shelf.",
            "file_id": "file-123",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert "New in the library: Biology 2023.pdf (Papers)" in captured["body"]
    assert captured["image"] == (b"JPEGDATA", "cover.jpg", "image/jpeg")

    monkeypatch.setattr(
        admin_router, "_resolve_thumbnail_file", lambda file_id, section: (None, None)
    )
    missing = client.post(
        "/admin/email-broadcast",
        json={"subject": "X", "body": "Y", "file_id": "nope"},
        headers=headers,
    )
    assert missing.status_code == 404
    assert missing.headers["x-error-code"] == "broadcast_file_missing"


def test_broadcast_idempotency_key_prevents_double_send(client, db_session, monkeypatch):
    """A retry with the same Idempotency-Key returns the stored counts
    instead of emailing everyone again; the same key with a different
    payload is a 409."""
    import routers.admin as admin_router

    owner_id, _ = _make_user(db_session, email="owner-idem@gmail.com", role="owner", totp=True)
    _make_user(db_session, email="student-idem@gmail.com")
    headers = {**auth_headers(_token(owner_id, db_session, mfa=True)), "Idempotency-Key": "broadcast-1"}

    sends = []

    def fake_broadcast(db, recipients, subject, body, image=None):
        sends.append(subject)
        return (len(recipients), 0, 0)

    monkeypatch.setattr(admin_router, "send_broadcast", fake_broadcast)
    payload = {"subject": "Library news", "body": "Hello."}

    first = client.post("/admin/email-broadcast", json=payload, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["sent"] == 1

    retry = client.post("/admin/email-broadcast", json=payload, headers=headers)
    assert retry.status_code == 200, retry.text
    assert retry.json()["deduplicated"] is True
    assert retry.json()["sent"] == 1
    assert sends == ["Library news"], "the retry must not send again"

    conflict = client.post(
        "/admin/email-broadcast",
        json={"subject": "Different", "body": "Hello."},
        headers=headers,
    )
    assert conflict.status_code == 409
    assert conflict.headers["x-error-code"] == "idempotency_conflict"
    assert sends == ["Library news"]


def test_search_ignores_accents_and_extra_whitespace(client, db_session, fake_drive_tree, verified_user_token):
    """Search normalization: an accented, messily-spaced query matches the
    plain file name ("Paper One.pdf") instead of returning nothing."""
    for q in ("páper", "PAPER  ONE", "paper one"):
        response = client.get(
            f"/drive/papers?section=papers&q={q.replace(' ', '%20')}",
            headers=auth_headers(verified_user_token),
        )
        assert response.status_code == 200, (q, response.text)
        assert response.json(), f"expected a match for {q!r}"


def test_overview_separates_quota_refused_from_failed(client, db_session):
    """failed_today counts unclaimed tickets only; quota-refused claims
    (allowance spent at claim time) report under quota_refused_today."""
    from datetime import datetime, timezone

    from models import DownloadLog

    owner_id, _ = _make_user(db_session, email="owner-ov@gmail.com", role="owner", totp=True)
    student_id, _ = _make_user(db_session, email="student-ov@gmail.com")
    now = datetime.now(timezone.utc)
    db = db_session()
    db.add_all([
        DownloadLog(user_id=student_id, file_id="f1", file_name="A.pdf", category="paper",
                    confirmed=True, downloaded_at=now),
        DownloadLog(user_id=student_id, file_id="f2", file_name="B.pdf", category="paper",
                    confirmed=False, downloaded_at=now),
        DownloadLog(user_id=student_id, file_id="f3", file_name="C.pdf", category="paper",
                    confirmed=False, quota_refused=True, downloaded_at=now),
    ])
    db.commit()
    db.close()

    body = client.get(
        "/admin/overview", headers=auth_headers(_token(owner_id, db_session, mfa=True))
    ).json()
    assert body["downloads"]["today"] == 1
    assert body["downloads"]["failed_today"] == 1
    assert body["downloads"]["unclaimed_today"] == 1
    assert body["downloads"]["quota_refused_today"] == 1
    today_row = body["daily"][-1]
    assert today_row["quota_refused"] == 1
    assert today_row["failed"] == 1
