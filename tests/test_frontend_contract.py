"""
Contract tests for the rewritten Next.js frontend (priam1247/zafar-frontend @ 7e25a17).

The frontend was rewritten as a Next.js 16 static export that talks to this API
directly from the browser. That makes every field name, status code, and custom
header below a public contract: renaming one silently breaks a screen that no
backend test would otherwise notice.

Each test names the frontend call site it protects so a future change to either
side can be reasoned about. Verified against the frontend sources at that commit:

  src/lib/api.ts              transport, header/error parsing, quota field names
  src/components/AuthScreen   /auth/login (form), /auth/register (JSON), /auth/resend
  src/components/ShelfScreen  /drive/categories, /drive/papers, /drive/download, confirm
  src/components/AdminScreen  every /admin route it calls, exports
  src/components/HelpScreen   POST /requests with {section,title,note}

Nothing here uses the network: routes are exercised through the FastAPI test
client against an in-memory SQLite database.
"""
import re

from conftest import auth_headers, delivered_code


# ---------------------------------------------------------------------------
# Transport contract
# ---------------------------------------------------------------------------

def test_login_accepts_form_body_with_email_field(client, db_session):
    """AuthScreen signs in with x-www-form-urlencoded {email, password}."""
    client.post("/auth/register", json={"name": "Form User", "email": "formuser@gmail.com", "password": "hunter22"})
    code = delivered_code("formuser@gmail.com")
    client.post("/auth/verify", json={"email": "formuser@gmail.com", "code": code})

    res = client.post(
        "/auth/login",
        data={"email": "formuser@gmail.com", "password": "hunter22"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]


def test_login_totp_code_travels_as_a_form_field(client, owner_factory):
    """AuthScreen retries the form with an extra `totp_code` field on 401 admin_totp_required."""
    res = client.post(
        "/auth/login",
        data={"email": owner_factory["email"], "password": owner_factory["password"]},
    )
    assert res.status_code == 401
    assert res.headers["X-Error-Code"] == "admin_totp_required"

    # A fresh step, because accepted steps cannot be replayed.
    code = owner_factory["totp_for_step"](owner_factory["current_step"]())
    res2 = client.post(
        "/auth/login",
        data={
            "email": owner_factory["email"],
            "password": owner_factory["password"],
            "totp_code": code,
        },
    )
    assert res2.status_code == 200, res2.text


def test_quota_field_names_match_what_the_frontend_reads(client, verified_user_token):
    """api.ts readQuotaBucket builds `${prefix}_left|_limit|_downloaded_today`."""
    res = client.get("/auth/quota", headers=auth_headers(verified_user_token))
    assert res.status_code == 200
    body = res.json()
    for prefix in ("papers", "books", "notes", "marking_keys"):
        assert f"{prefix}_left" in body
        assert f"{prefix}_limit" in body
        assert f"{prefix}_downloaded_today" in body
        assert isinstance(body[f"{prefix}_left"], int)
        assert isinstance(body[f"{prefix}_limit"], int)
        assert isinstance(body[f"{prefix}_downloaded_today"], int)


def test_error_code_and_retry_after_headers_are_readable_across_cors(client, monkeypatch):
    """api.ts reads X-Error-Code and Retry-After off the response, so they must be
    exposed to browser JS in the CORS reply (not just present on the wire)."""
    import main

    for middleware in main.app.user_middleware:
        if middleware.cls.__name__ == "CORSMiddleware":
            exposed = {h.lower() for h in middleware.kwargs.get("expose_headers", [])}
            allowed = {h.lower() for h in middleware.kwargs.get("allow_headers", [])}
            origins = middleware.kwargs.get("allow_origins", [])
            break
    else:  # pragma: no cover
        raise AssertionError("CORSMiddleware is not installed")

    assert "x-error-code" in exposed
    assert "retry-after" in exposed
    assert "x-total-count" in exposed
    assert "authorization" in allowed
    assert "content-type" in allowed

    # The rewritten frontend calls the API from exactly this origin.
    assert "https://studymw.netlibrary.dpdns.org" in origins
    # Browser preflight must be answered for the methods AdminScreen uses.
    for middleware in main.app.user_middleware:
        if middleware.cls.__name__ == "CORSMiddleware":
            methods = set(middleware.kwargs.get("allow_methods", []))
            assert {"GET", "POST", "PATCH", "DELETE", "OPTIONS"} <= methods


def test_camel_case_422_detail_is_still_shaped_for_the_frontend(client):
    """api.ts extractErrorMessage flattens [{loc:[...,'field'], msg}] into "field: msg"."""
    res = client.post("/auth/register", json={"name": "X", "email": "not-a-gmail@example.com", "password": "hunter22"})
    assert res.status_code == 422
    detail = res.json()["detail"]
    assert isinstance(detail, list)
    entry = detail[0]
    assert isinstance(entry.get("loc"), list)
    assert entry["loc"][-1] == "email"
    assert isinstance(entry.get("msg"), str)


# ---------------------------------------------------------------------------
# Library contract
# ---------------------------------------------------------------------------

def test_categories_is_a_bare_array_of_strings(client, fake_drive_tree, verified_user_token):
    """ShelfScreen maps each element as a string (or {name}) into folder chips."""
    res = client.get("/drive/categories?section=papers", headers=auth_headers(verified_user_token))
    assert res.status_code == 200
    cats = res.json()
    assert isinstance(cats, list)
    assert all(isinstance(c, str) for c in cats)


def test_papers_page_carries_total_count_header_and_no_download_url(client, fake_drive_tree, verified_user_token):
    """ShelfScreen reads X-Total-Count and must never receive a permanent URL."""
    res = client.get("/drive/papers?section=papers&limit=50&offset=0", headers=auth_headers(verified_user_token))
    assert res.status_code == 200
    total = res.headers["X-Total-Count"]
    assert total.isdigit()
    for item in res.json():
        assert set(item) == {"id", "name", "category", "size_bytes"}
        assert "download_url" not in item


def test_summary_endpoint_returns_shelf_totals_and_resolved_featured(client, db_session, fake_drive_tree, verified_user_token):
    """HomeScreen's instant-landing call: per-section PDF counts + resolved featured.

    The landing must agree with the shelf on the same section, and the featured
    cards must carry real display fields -- never invented values. An id that no
    longer resolves in the library is simply absent, not an error.
    """
    import models

    with db_session() as session:
        session.add(models.AdminSiteSettings(
            id=1, announcement="", maintenance=False,
            featured_json='["file-1", "file-2", "fabricated-id"]',
            limits_json="{}",
        ))
        session.commit()

    res = client.get("/drive/summary", headers=auth_headers(verified_user_token))
    assert res.status_code == 200, res.text
    body = res.json()
    assert set(body) == {"sections", "featured"}
    assert set(body["sections"]) == {"papers", "primary", "books", "notes", "marking-keys"}
    assert all(isinstance(n, int) and n >= 1 for n in body["sections"].values())

    # The landing's numbers must be the shelf's numbers for the same section.
    papers = client.get(
        "/drive/papers?section=papers&limit=50&offset=0",
        headers=auth_headers(verified_user_token),
    )
    assert body["sections"]["papers"] == int(papers.headers["X-Total-Count"])

    assert [f["id"] for f in body["featured"]] == ["file-1", "file-2"]
    assert body["featured"][0]["name"] == "Paper One.pdf"
    assert body["featured"][0]["category"] == "MSCE Maneb"
    # Section is reported in the landing's own resolution order (books first).
    assert body["featured"][0]["section"] == "books"
    for item in body["featured"]:
        assert set(item) == {"id", "name", "section", "category", "size_bytes"}


def test_summary_endpoint_returns_empty_featured_list_when_nothing_configured(client, fake_drive_tree, verified_user_token):
    """A landing with no featured curation still answers with real totals."""
    res = client.get("/drive/summary", headers=auth_headers(verified_user_token))
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["featured"] == []
    assert body["sections"]["papers"] >= 1


def test_summary_endpoint_raises_502_only_when_every_section_is_unreachable(client, monkeypatch, verified_user_token):
    """An outage is reported, not dressed up as an empty library."""
    import routers.drive as drive_router
    from errors import APIError

    def always_fail(section, force_refresh=False):
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")

    monkeypatch.setattr(drive_router, "_list_section_files", always_fail)
    res = client.get("/drive/summary", headers=auth_headers(verified_user_token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "library_unreachable"


def test_summary_endpoint_omits_a_failed_section_instead_of_zeroing_it(client, monkeypatch, fake_drive_tree, verified_user_token):
    """One dead source must not zero out the other sections' real counts."""
    import routers.drive as drive_router
    from errors import APIError

    real_list = drive_router._list_section_files

    def fail_books(section, force_refresh=False):
        if section == "books":
            raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")
        return real_list(section, force_refresh=force_refresh)

    monkeypatch.setattr(drive_router, "_list_section_files", fail_books)
    res = client.get("/drive/summary", headers=auth_headers(verified_user_token))
    assert res.status_code == 200, res.text
    body = res.json()
    assert "books" not in body["sections"]
    assert body["sections"]["papers"] >= 1


def test_primary_section_is_listable_and_shares_the_papers_quota(client, verified_user_token):
    """ShelfScreen's Primary tab sends section=primary but bills papers_*."""
    import routers.drive as drive_router
    assert drive_router.SECTION_QUOTA_CATEGORY["primary"] == "paper"


def test_download_ticket_returns_a_non_null_download_id(client, fake_drive_tree, verified_user_token):
    """ShelfScreen still calls queueConfirm(ticket.download_id) then /drive/confirm/{id}.

    The id must be a real integer because the client queues it for a retry. The
    endpoint is now a no-op -- it reports state instead of spending a unit, since
    the allowance is spent by the proxy's claim.
    """
    res = client.post("/drive/download/file-1?section=papers", headers=auth_headers(verified_user_token))
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["download_id"] is not None
    assert isinstance(body["download_id"], int)
    assert body["url"].startswith("https://downloads.example.test/dl/")
    assert body["expires_in"] > 0
    assert "quota" in body

    # Confirm reports state; it must not spend the allowance.
    confirm = client.post(f"/drive/confirm/{body['download_id']}", headers=auth_headers(verified_user_token))
    assert confirm.status_code == 200
    assert confirm.json() == {"status": "pending"}
    quota = client.get("/auth/quota", headers=auth_headers(verified_user_token)).json()
    assert quota["papers_downloaded_today"] == 0


def test_download_requires_section_because_the_client_always_sends_it(client, fake_drive_tree, verified_user_token):
    """ShelfScreen passes ?section=... on every ticket request."""
    res = client.post("/drive/download/file-1", headers=auth_headers(verified_user_token))
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# Student intake contract (HelpScreen)
# ---------------------------------------------------------------------------

def test_request_form_accepts_the_exact_payload_helpscreen_sends(client, verified_user_token):
    res = client.post(
        "/requests",
        json={"section": "primary", "title": "Standard 8 science", "note": "Term two"},
        headers=auth_headers(verified_user_token),
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["status"] == "open"
    assert body["section"] == "primary"
    assert isinstance(body["created_at"], str)


def test_request_form_rejects_fields_it_no_longer_sends(client, verified_user_token):
    """extra="forbid" keeps the contract tight; HelpScreen sends only these three."""
    res = client.post(
        "/requests",
        json={"section": "primary", "title": "ok", "email": "spoof@gmail.com"},
        headers=auth_headers(verified_user_token),
    )
    assert res.status_code == 422


def test_report_flow_resolves_the_name_server_side(client, fake_drive_tree, verified_user_token):
    res = client.post(
        "/reports",
        json={"file_id": "file-1", "reason": "broken download"},
        headers=auth_headers(verified_user_token),
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["file_name"] == "Paper One.pdf"


# ---------------------------------------------------------------------------
# Admin contract (AdminScreen)
# ---------------------------------------------------------------------------

def test_admin_routes_used_by_adminscreen_exist_and_are_role_gated(client, verified_user_token):
    """/admin/whoami gates the portal; students must get a machine code, not a 404."""
    res = client.get("/admin/whoami", headers=auth_headers(verified_user_token))
    assert res.status_code == 403
    assert res.headers["X-Error-Code"] == "admin_forbidden"


def test_admin_user_row_shape_matches_adminscreen_fields(admin_client, admin_token, verified_user_token):
    res = admin_client.get("/admin/users?limit=25&offset=0", headers=auth_headers(admin_token))
    assert res.status_code == 200
    assert "X-Total-Count" in res.headers
    rows = res.json()
    assert isinstance(rows, list) and rows
    for field in ("id", "email", "name", "role", "suspended", "is_verified",
                  "signup_method", "created_at", "last_active_at", "downloads"):
        assert field in rows[0]


def test_admin_settings_shape_matches_adminscreen_limit_fields(admin_client, admin_token):
    res = admin_client.get("/admin/settings", headers=auth_headers(admin_token))
    assert res.status_code == 200
    body = res.json()
    assert set(body["limits"]) == {"papers", "books", "notes", "marking_keys"}
    assert isinstance(body["featured"], list)
    assert isinstance(body["announcement"], str)


def test_admin_export_returns_an_absolute_https_url(admin_client, admin_token, monkeypatch):
    """AdminScreen does window.location.href = r.data.url, so it must be absolute.

    It must also be https: this link downloads a CSV of every user's email, name
    and activity. An earlier version of this test accepted `^https?://`, which
    blessed exactly the cleartext-export bug it was supposed to catch.
    """
    from config import settings
    monkeypatch.setattr(settings, "public_base_url", "https://api.example.test")

    res = admin_client.post("/admin/export/users", json={}, headers=auth_headers(admin_token))
    assert res.status_code == 200
    url = res.json()["url"]
    assert re.match(r"^https://api\.example\.test/admin/export-download\?kind=users&", url), url
    assert not url.startswith("http://")


def test_admin_export_refuses_to_emit_a_cleartext_link(admin_client, admin_token, monkeypatch):
    """Without a configured HTTPS origin, refuse rather than leak PII over http."""
    from config import settings
    monkeypatch.setattr(settings, "public_base_url", "")

    res = admin_client.post("/admin/export/users", json={}, headers=auth_headers(admin_token))
    assert res.status_code == 503
    assert res.headers["X-Error-Code"] == "admin_export_base_unavailable"


def test_admin_delete_returns_204_without_a_body(admin_client, admin_token):
    """adminRequest special-cases 204 and must not try to parse JSON."""
    created = admin_client.post(
        "/auth/register",
        json={"name": "Del", "email": "deleteme@gmail.com", "password": "hunter22"},
    )
    assert created.status_code == 201
    rows = admin_client.get("/admin/users?q=deleteme%40gmail.com", headers=auth_headers(admin_token)).json()
    user_id = rows[0]["id"]
    res = admin_client.delete(f"/admin/users/{user_id}", headers=auth_headers(admin_token))
    assert res.status_code == 204
    assert res.content in (b"", b"null")


def test_site_config_is_public_and_has_the_display_keys(client):
    """AppShell renders the announcement/maintenance banner from this unauthenticated call."""
    res = client.get("/site-config")
    assert res.status_code == 200
    body = res.json()
    assert set(body) == {"announcement", "maintenance", "featured"}
    assert isinstance(body["announcement"], str)
    assert isinstance(body["maintenance"], bool)
    assert isinstance(body["featured"], list)


# ---------------------------------------------------------------------------
# Behaviours the rewrite relies on that the audit found broken
# ---------------------------------------------------------------------------

def test_unknown_email_login_does_not_reveal_account_existence_by_speed(client):
    """Regression for the timing oracle: an unknown email must still pay for bcrypt.

    We cannot assert wall-clock equality in CI, but we can assert the code path
    always runs a hash compare, which is what removes the ~55ms vs ~0ms gap.
    """
    import auth as auth_module

    called = {"n": 0}
    real = auth_module.verify_password_or_dummy

    def spy(plain, hashed):
        called["n"] += 1
        assert hashed is None  # the account genuinely does not exist
        return real(plain, hashed)

    import routers.auth as auth_router
    original = auth_router.verify_password_or_dummy
    auth_router.verify_password_or_dummy = spy
    try:
        res = client.post("/auth/login", data={"email": "ghost@gmail.com", "password": "hunter22"})
    finally:
        auth_router.verify_password_or_dummy = original

    assert res.status_code == 401
    assert res.json()["detail"] == "Incorrect email or password"
    assert called["n"] == 1


def test_passwords_longer_than_bcrypt_can_read_are_rejected(client):
    """bcrypt silently ignores bytes past 72, so two passwords sharing a 72-byte
    prefix would authenticate identically. Reject instead of accepting dead input."""
    long_password = "a" * 73
    res = client.post(
        "/auth/register",
        json={"name": "Long", "email": "longpass@gmail.com", "password": long_password},
    )
    assert res.status_code == 422
    assert "72" in res.text


def test_multibyte_password_limit_is_measured_in_bytes(client):
    """A 30-character password of 3-byte chars is 90 bytes and must be rejected."""
    res = client.post(
        "/auth/register",
        json={"name": "Bytes", "email": "bytes@gmail.com", "password": "密" * 30},
    )
    assert res.status_code == 422


def test_duplicate_registration_race_never_escapes_as_500(client, db_session):
    """Sequential half of the race: the loser of a duplicate signup re-arms the
    pending account instead of 500ing, and says nothing about it existing (H5-1).
    """
    first = client.post(
        "/auth/register",
        json={"name": "Race", "email": "raceuser@gmail.com", "password": "hunter22"},
    )
    assert first.status_code == 201
    second = client.post(
        "/auth/register",
        json={"name": "Race", "email": "raceuser@gmail.com", "password": "hunter22"},
    )
    assert second.status_code == 201, second.text
    assert second.json() == first.json()


def test_refresh_and_logout_are_part_of_the_frontend_contract(client, db_session):
    """H5-3: a 12-hour token only works if the client can renew and end sessions."""
    client.post(
        "/auth/register",
        json={"name": "Session", "email": "session@gmail.com", "password": "hunter22"},
    )
    client.post("/auth/verify", json={"email": "session@gmail.com", "code": delivered_code("session@gmail.com")})
    token = client.post(
        "/auth/login", data={"email": "session@gmail.com", "password": "hunter22"}
    ).json()["access_token"]

    # A fresh token cannot be extended yet (no infinite-session upgrade path).
    fresh = client.post("/auth/refresh", headers=auth_headers(token))
    assert fresh.status_code == 400
    assert fresh.headers["x-error-code"] == "refresh_not_due"

    assert client.post("/auth/logout", headers=auth_headers(token)).status_code == 200
    # Every token minted before the logout is dead, on every device.
    assert client.get("/auth/me", headers=auth_headers(token)).status_code == 401
    assert client.post("/auth/refresh", headers=auth_headers(token)).status_code == 401
