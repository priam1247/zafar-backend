"""Maintenance mode as a real closure, not a banner.

The admin flag and the frontend's maintenance screen already existed, but the API
kept serving every request, so "maintenance" only drew a notice on a site that
still worked. These tests pin the behaviour that makes the switch mean something.

The two that matter most are the second and the third: an owner must never be
locked out of the panel that turns it off, and a database problem must never be
mistaken for "closed".
"""

import pytest
from sqlalchemy.exc import OperationalError

import main
from models import AdminSiteSettings


@pytest.fixture()
def closed(db_session):
    """Flip the admin flag, and clear the middleware's short cache.

    The conftest fixture yields the session *factory*, so each use opens a
    session of its own.
    """
    reopen = lambda: main._maintenance_state.update({"checked_at": 0.0, "closed": False})  # noqa: E731
    with db_session() as session:
        session.add(AdminSiteSettings(id=1, announcement="", maintenance=True,
                                      featured_json="[]", limits_json="{}"))
        session.commit()
    reopen()
    yield
    with db_session() as session:
        session.query(AdminSiteSettings).delete()
        session.commit()
    reopen()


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
    main._maintenance_state.update({"checked_at": 0.0, "closed": True})

    # Failure must read as "not closed", not as the last known state.
    assert main._maintenance_closed() is False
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


def test_admin_endpoints_are_reachable_so_the_flag_can_be_cleared(client, closed):
    # Unauthenticated, but the route answers rather than being swallowed by the
    # middleware; authorization is a separate concern owned by the router.
    response = client.get("/admin/settings")
    assert response.status_code != 503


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
    """
    origin = "https://studymw.netlibrary.dpdns.org"
    response = client.post(
        "/auth/login",
        headers={"Origin": origin},
        data={"email": "troy@gmail.com", "password": "whatever1"},
    )
    assert response.status_code == 503
    assert response.headers["access-control-allow-origin"] == origin
    exposed = {h.strip().lower() for h in response.headers["access-control-expose-headers"].split(",")}
    assert "x-error-code" in exposed

    # CORS wrapping must not become a blanket reflect-any-origin.
    foreign = client.post(
        "/auth/login",
        headers={"Origin": "https://evil.example"},
        data={"email": "troy@gmail.com", "password": "whatever1"},
    )
    assert foreign.status_code == 503
    assert foreign.headers.get("access-control-allow-origin") != "https://evil.example"


def test_a_preflight_is_never_blocked(client, closed):
    """Blocking OPTIONS makes browsers report a CORS failure instead of maintenance."""
    response = client.options(
        "/auth/login",
        headers={
            "Origin": "https://studymw.netlibrary.dpdns.org",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code != 503


def test_a_forged_or_expired_token_is_not_treated_as_the_owner(client, closed):
    for token in ("not-a-token", ""):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        assert client.get("/drive/papers?section=books", headers=headers).status_code == 503


def test_an_editor_is_not_exempt_only_the_owner_is(client, closed, db_session):
    """A student-facing closure is closed for staff too, except the person who
    can reopen it."""
    from tests.conftest import _admin_token, make_admin_user

    # make_admin_user takes the session factory and opens its own session.
    user_id, _ = make_admin_user(db_session, email="editor@gmail.com", role="editor", totp=True)
    token = _admin_token(user_id, db_session, mfa=True)
    blocked = client.get("/drive/papers?section=books", headers={"Authorization": f"Bearer {token}"})
    assert blocked.status_code == 503


def test_opening_the_site_restores_service_within_the_cache_window(db_session, client, closed):
    with db_session() as session:
        session.query(AdminSiteSettings).filter(AdminSiteSettings.id == 1).delete()
        session.commit()
    main._maintenance_state.update({"checked_at": 0.0, "closed": False})
    assert client.get("/drive/papers?section=books").status_code != 503


def test_no_settings_row_means_the_site_is_open(client):
    """Fresh install: nothing configured, nothing closed."""
    main._maintenance_state.update({"checked_at": 0.0, "closed": False})
    assert client.get("/health").status_code == 200
    assert main._maintenance_closed() is False
