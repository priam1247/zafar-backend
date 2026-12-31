"""Maintenance mode as a real closure, not a banner.

The admin flag and the frontend's maintenance screen already existed, but the API
kept serving every request, so "maintenance" only drew a notice on a site that
still worked. These tests pin the behaviour that makes the switch mean something.

The contract (aligned with the frontend's MaintenanceGate): /auth stays live
while closed — students sign in and land on the maintenance screen, and an
owner with an expired session can sign back in to reopen — while the
library/data surface refuses everyone but the owner, server-side. A database
problem must never be mistaken for "closed".
"""

from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import OperationalError

import main
import site_settings
from models import AdminSiteSettings


@pytest.fixture()
def closed(db_session):
    """Flip the admin flag, and clear the flag cache in site_settings.

    The conftest fixture yields the session *factory*, so each use opens a
    session of its own.
    """
    with db_session() as session:
        session.add(AdminSiteSettings(id=1, announcement="", maintenance=True,
                                      featured_json="[]", limits_json="{}"))
        session.commit()
    site_settings.bust_maintenance_cache()
    yield
    with db_session() as session:
        session.query(AdminSiteSettings).delete()
        session.commit()
    site_settings.bust_maintenance_cache()


def test_a_student_request_is_refused_while_closed(client, closed):
    response = client.get("/drive/papers?section=books")
    assert response.status_code == 503
    assert response.json()["maintenance"] is True
    assert response.headers["x-error-code"] == "maintenance"
    # Tells a pinger and a search engine "later", not "gone".
    assert response.headers["retry-after"] == "300"
    assert response.headers["cache-control"] == "no-store"


def test_the_owner_gets_through(client, closed, admin_token):
    """Otherwise the switch cannot be turned off from inside the site.

    Deliberately a student-facing route, not /admin: /admin is exempt by prefix,
    so testing there would pass even with no owner check at all.
    """
    headers = {"Authorization": f"Bearer {admin_token}"}
    response = client.get("/drive/papers?section=books", headers=headers)
    assert response.status_code != 503, response.text


def test_a_database_failure_does_not_close_the_site(client, monkeypatch):
    """A dead DB already has its own 503; it must not be mistaken for "closed".

    Checks a student-facing route rather than /health: /health is exempt, so a
    test there would pass even if a DB blip returned "closed".
    """
    def explode(*args, **kwargs):
        raise OperationalError("SELECT 1", {}, Exception("connection lost"))

    import database

    monkeypatch.setattr(database, "SessionLocal", explode)
    # Even a stale "closed" report must be re-checked, and the failure must
    # read as "not closed", not as the last known state.
    site_settings._maintenance_state.update({"checked_at": 0.0, "closed": True})

    assert site_settings.maintenance_closed_cached() is False
    assert client.get("/site-config").status_code == 200


def test_a_reader_with_no_token_is_refused_not_let_through(client, closed):
    """The bypass must depend on being the owner, not on sending a header."""
    assert client.get("/drive/papers?section=books").status_code == 503


def test_health_and_site_config_stay_up_while_closed(client, closed):
    """The frontend needs /site-config to be able to draw its maintenance screen."""
    assert client.get("/health").status_code == 200
    config = client.get("/site-config")
    assert config.status_code == 200
    assert config.json()["maintenance"] is True
    assert config.headers["cache-control"] == "no-store"


def test_settings_refuse_non_owners_while_closed(client, closed):
    # /admin is not exempt: the middleware answers before auth, so even an
    # unauthenticated settings read gets the maintenance 503, not a 401.
    # The owner still reaches PATCH through the bypass (see
    # test_patch_flips_immediately_and_audits_the_transition).
    response = client.get("/admin/settings")
    assert response.status_code == 503
    assert response.headers["x-error-code"] == "maintenance"


def test_maintenance_503_carries_cors_headers_so_the_browser_can_read_it(client, closed):
    """The refusal must be readable by browser JS, or it looks like a dead server.

    Regression (live, 2026-12-30): production had maintenance on, Koyeb was
    healthy, yet the login screen said "Could not reach the server." The
    middleware short-circuits its 503 *outside* CORSMiddleware, so the
    response carried no Access-Control-Allow-Origin. Browsers discard such a
    response entirely and `fetch()` rejects with a network TypeError — the
    frontend never sees the 503, its X-Error-Code, or the maintenance
    explanation. A preflight passing (next test) is not enough: the actual
    refusal has to carry the headers too.

    Uses /drive/papers, which the middleware itself refuses.
    """
    origin = "https://studymw.netlibrary.dpdns.org"
    response = client.get(
        "/drive/papers?section=books", headers={"Origin": origin}
    )
    assert response.status_code == 503
    assert response.headers["access-control-allow-origin"] == origin
    exposed = {h.strip().lower() for h in response.headers["access-control-expose-headers"].split(",")}
    assert "x-error-code" in exposed

    # CORS wrapping must not become a blanket reflect-any-origin.
    foreign = client.get(
        "/drive/papers?section=books", headers={"Origin": "https://evil.example"}
    )
    assert foreign.status_code == 503
    assert foreign.headers.get("access-control-allow-origin") != "https://evil.example"


def test_a_preflight_is_never_blocked(client, closed):
    """Blocking OPTIONS makes browsers report a CORS failure instead of maintenance."""
    response = client.options(
        "/drive/papers?section=books",
        headers={
            "Origin": "https://studymw.netlibrary.dpdns.org",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code != 503


def test_a_forged_or_expired_token_is_not_treated_as_the_owner(client, closed):
    for token in ("not-a-token", ""):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        assert client.get("/drive/papers?section=books", headers=headers).status_code == 503


def test_editor_and_viewer_are_blocked_like_students(client, closed, db_session):
    """Only `owner` bypasses — editors/viewers are staff, but during closure
    they are refused exactly like students, on /admin routes too (handover
    §3.3 matrix). The check must be role == "owner" from the DB row, never
    is_admin()."""
    from tests.conftest import _admin_token, make_admin_user

    for role in ("editor", "viewer"):
        # make_admin_user takes the session factory and opens its own session.
        user_id, _ = make_admin_user(
            db_session, email=f"{role}closed@gmail.com", role=role, totp=True
        )
        token = _admin_token(user_id, db_session, mfa=True)
        headers = {"Authorization": f"Bearer {token}"}
        for url in ("/drive/papers?section=books", "/admin/overview", "/admin/settings"):
            blocked = client.get(url, headers=headers)
            assert blocked.status_code == 503, (role, url, blocked.text)
            assert blocked.headers["x-error-code"] == "maintenance"


def test_whoami_stays_reachable_while_closed(client, closed, db_session, admin_token):
    """The frontend gate reads /admin/whoami for its owner signal even while
    closed — editor/viewer must still get their role, students still 403."""
    from tests.conftest import _admin_token, make_admin_user

    owner = client.get("/admin/whoami", headers={"Authorization": f"Bearer {admin_token}"})
    assert owner.status_code == 200, owner.text
    assert owner.json()["role"] == "owner"

    editor_id, _ = make_admin_user(
        db_session, email="editorwhoami@gmail.com", role="editor", totp=True
    )
    editor = client.get(
        "/admin/whoami",
        headers={"Authorization": f"Bearer {_admin_token(editor_id, db_session, mfa=True)}"},
    )
    assert editor.status_code == 200, editor.text
    assert editor.json()["role"] == "editor"

    _student(db_session, email="studentwhoami@gmail.com")
    signed_in = client.post("/auth/login", data={
        "email": "studentwhoami@gmail.com", "password": "hunter22",
    })
    student = client.get(
        "/admin/whoami",
        headers={"Authorization": f"Bearer {signed_in.json()['access_token']}"},
    )
    assert student.status_code == 403


def test_opening_the_site_restores_service(db_session, client, closed):
    with db_session() as session:
        session.query(AdminSiteSettings).filter(AdminSiteSettings.id == 1).delete()
        session.commit()
    site_settings.bust_maintenance_cache()
    assert client.get("/drive/papers?section=books").status_code != 503


def _student(db_session, *, email="closedstudent@gmail.com", password="hunter22", verified=True):
    from auth import hash_password
    from models import User

    db = db_session()
    user = User(
        email=email, username=email.split("@")[0], name="Closed Student",
        hashed_password=hash_password(password), is_verified=verified,
        signup_method="email", verification_attempts=0, reset_attempts=0,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    user_id = user.id
    db.close()
    return user_id


def test_owner_can_log_in_fresh_while_closed_and_reopen_the_site(client, closed, owner_factory):
    """The lockout trap: expired owner token + closed site must not be a dead end.

    Only a *pre-existing* owner token used to bypass maintenance. An owner
    whose token had expired then had no way to sign in — login itself was
    refused — and no way to reach the panel that turns maintenance off,
    short of editing the flag directly in the database. Login must still
    work for the owner (TOTP included); the fresh token then reopens the
    site through the ordinary admin settings call, and the flip takes
    effect in that same request (no cache-TTL grace period).
    """
    # No Authorization header anywhere: this is a cold sign-in.
    challenged = client.post("/auth/login", data={
        "email": owner_factory["email"], "password": owner_factory["password"],
    })
    assert challenged.status_code == 401
    assert challenged.headers["x-error-code"] == "admin_totp_required"

    signed_in = client.post("/auth/login", data={
        "email": owner_factory["email"],
        "password": owner_factory["password"],
        "totp_code": owner_factory["totp_for_step"](owner_factory["current_step"]()),
    })
    assert signed_in.status_code == 200, signed_in.text
    from jose import jwt as _jwt

    assert _jwt.get_unverified_claims(signed_in.json()["access_token"])["role"] == "owner"
    headers = {"Authorization": f"Bearer {signed_in.json()['access_token']}"}

    reopened = client.patch("/admin/settings", json={"maintenance": False}, headers=headers)
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["maintenance"] is False

    # No manual cache poke: the PATCH busted the cache, so the very next
    # student request already sees the site open.
    assert client.get("/drive/papers?section=books").status_code != 503


def test_student_login_succeeds_while_closed_but_the_library_stays_shut(client, closed, db_session):
    """Sign-in is live during closure; the library is not (frontend contract).

    The frontend gate assumes auth routes stay reachable so a student can
    sign in and then see the maintenance screen after landing on /home.
    Refusing the login itself surfaced as a credential error on the login
    page. A valid session still opens nothing while closed, and a wrong
    password answers the ordinary 401.
    """
    _student(db_session)

    wrong = client.post("/auth/login", data={
        "email": "closedstudent@gmail.com", "password": "nope-nope",
    })
    assert wrong.status_code == 401
    assert wrong.headers["x-error-code"] == "bad_credentials"

    signed_in = client.post("/auth/login", headers={
        "Origin": "https://studymw.netlibrary.dpdns.org",
    }, data={
        "email": "closedstudent@gmail.com", "password": "hunter22",
    })
    assert signed_in.status_code == 200, signed_in.text
    token = signed_in.json()["access_token"]
    assert token

    blocked = client.get(
        "/drive/papers?section=books", headers={"Authorization": f"Bearer {token}"}
    )
    assert blocked.status_code == 503
    assert blocked.headers["x-error-code"] == "maintenance"
    assert blocked.json()["maintenance"] is True


def test_token_refresh_works_while_closed_but_opens_nothing(client, closed, db_session):
    """A session that lapses during closure must refresh cleanly into the
    maintenance screen, not bounce the student back to a dead login."""
    from datetime import timedelta
    from jose import jwt

    import config
    from models import User

    user_id = _student(db_session)
    db = db_session()
    user = db.query(User).filter_by(id=user_id).one()
    # Refresh is only due late in a token's life (see test_auth.py), so mint
    # an aged-but-valid token directly.
    aged_iat = datetime.now(timezone.utc) - timedelta(
        minutes=config.settings.jwt_refresh_after_minutes + 5
    )
    aged = jwt.encode(
        {"sub": user.username, "uid": user.id, "iat": aged_iat.timestamp(),
         "exp": datetime.now(timezone.utc) + timedelta(minutes=60)},
        config.settings.jwt_secret_key, algorithm=config.settings.jwt_algorithm,
    )
    db.close()

    refreshed = client.post(
        "/auth/refresh", headers={"Authorization": f"Bearer {aged}"}
    )
    assert refreshed.status_code == 200, refreshed.text

    blocked = client.get("/drive/papers?section=books", headers={
        "Authorization": f"Bearer {refreshed.json()['access_token']}",
    })
    assert blocked.status_code == 503
    assert blocked.headers["x-error-code"] == "maintenance"


def test_google_sign_in_while_closed_succeeds(client, closed, db_session, monkeypatch):
    """Google sign-in follows the same rule as password sign-in: live while
    closed. The usual account effects (verifying a pending account, replacing
    its password, creating a first-ever account) happen normally; the
    library stays shut behind the middleware."""
    import config
    import routers.auth as auth_router
    from models import User

    monkeypatch.setattr(config.settings, "google_client_id", "test-client.apps.googleusercontent.com")
    _student(db_session, email="existingclosed@gmail.com", verified=False)
    db = db_session()
    original_hash = db.query(User).filter_by(email="existingclosed@gmail.com").one().hashed_password
    db.close()

    monkeypatch.setattr(
        auth_router.google_id_token, "verify_oauth2_token",
        lambda *a, **k: {"sub": "s", "email": "existingclosed@gmail.com", "email_verified": True},
    )
    signed_in = client.post("/auth/google", json={"credential": "verified-token"})
    assert signed_in.status_code == 200, signed_in.text
    assert signed_in.json()["access_token"]

    db = db_session()
    user = db.query(User).filter_by(email="existingclosed@gmail.com").one()
    assert user.is_verified is True
    assert user.hashed_password != original_hash
    db.close()

    monkeypatch.setattr(
        auth_router.google_id_token, "verify_oauth2_token",
        lambda *a, **k: {"sub": "s2", "email": "brandnewclosed@gmail.com", "email_verified": True},
    )
    created = client.post("/auth/google", json={"credential": "verified-token"})
    assert created.status_code == 200, created.text
    db = db_session()
    assert db.query(User).filter_by(email="brandnewclosed@gmail.com").first() is not None
    db.close()


def test_registration_stays_open_while_closed(client, closed):
    """Like sign-in, signup stays live; the new account still cannot reach
    the library until maintenance ends (covered by the login test)."""
    response = client.post("/auth/register", json={
        "name": "New", "email": "newclosed@gmail.com", "password": "hunter22",
    })
    assert response.status_code == 201, response.text


def test_patch_flips_immediately_and_audits_the_transition(client, db_session, admin_token):
    """Frozen MUSTs #7/#37: PATCH commits, busts the cache in the same request,
    and writes exactly one settings.update audit row per flip."""
    import json as _json

    from models import AdminAuditLog, User

    headers = {"Authorization": f"Bearer {admin_token}"}
    db = db_session()
    owner_email = db.query(User).filter_by(username="owner").one().email
    db.close()

    turned_on = client.patch("/admin/settings", json={
        "announcement": "Adding MSCE 2025 papers", "maintenance": True,
    }, headers=headers)
    assert turned_on.status_code == 200, turned_on.text
    # No cache-TTL grace: the very next public poll already reports closed.
    assert client.get("/site-config").json()["maintenance"] is True
    assert client.get("/drive/papers?section=books").status_code == 503

    turned_off = client.patch("/admin/settings", json={"maintenance": False}, headers=headers)
    assert turned_off.status_code == 200, turned_off.text
    assert client.get("/site-config").json()["maintenance"] is False

    db = db_session()
    updates = (
        db.query(AdminAuditLog)
        .filter(AdminAuditLog.action == "settings.update",
                AdminAuditLog.actor_email == owner_email)
        .order_by(AdminAuditLog.id)
        .all()
    )
    # The frozen contract (MUST #37) is exactly one settings.update row per
    # flip — changed fields, actor, same transaction — and no separate
    # maintenance_on/off actions.
    assert db.query(AdminAuditLog).filter(
        AdminAuditLog.action.in_(["maintenance_on", "maintenance_off"])
    ).count() == 0
    db.close()
    assert [row.target for row in updates] == ["site", "site"]
    assert _json.loads(updates[0].detail) == {"fields": ["announcement", "maintenance"]}
    assert _json.loads(updates[1].detail) == {"fields": ["maintenance"]}


def test_a_demoted_owner_loses_the_bypass_role_comes_from_the_row(client, closed, db_session):
    """A token minted while its user was owner must stop bypassing the moment
    the DB row says editor — the claim in the token is never consulted."""
    from models import User
    from tests.conftest import _admin_token, make_admin_user

    user_id, _ = make_admin_user(
        db_session, email="demotedowner@gmail.com", role="owner", totp=True
    )
    token = _admin_token(user_id, db_session, mfa=True)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/drive/papers?section=books", headers=headers).status_code != 503

    db = db_session()
    db.query(User).filter_by(id=user_id).one().role = "editor"
    db.commit()
    db.close()

    blocked = client.get("/drive/papers?section=books", headers=headers)
    assert blocked.status_code == 503
    assert blocked.headers["x-error-code"] == "maintenance"


def test_announcement_over_240_chars_is_rejected(client, admin_token):
    """Frozen MUST #39: the student-facing note is capped at 240 chars;
    240 exactly still saves."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    too_long = client.patch("/admin/settings", json={"announcement": "x" * 241}, headers=headers)
    assert too_long.status_code == 422

    saved = client.patch("/admin/settings", json={"announcement": "x" * 240}, headers=headers)
    assert saved.status_code == 200, saved.text
    assert saved.json()["announcement"] == "x" * 240


def test_no_settings_row_means_the_site_is_open(client):
    """Fresh install: nothing configured, nothing closed."""
    site_settings.bust_maintenance_cache()
    assert client.get("/health").status_code == 200
    assert site_settings.maintenance_closed_cached() is False
    # main re-exports the cached check the middleware uses.
    assert main.maintenance_closed_cached() is False
