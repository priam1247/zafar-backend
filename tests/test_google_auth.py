from jose import jwt


def _enable_google(monkeypatch):
    import config

    monkeypatch.setattr(config.settings, "google_client_id", "test-client.apps.googleusercontent.com")


def test_google_login_disabled_without_client_id(client, monkeypatch):
    import config

    monkeypatch.setattr(config.settings, "google_client_id", "")
    response = client.post("/auth/google", json={"credential": "test-id-token"})
    assert response.status_code == 503
    assert response.headers["x-error-code"] == "google_not_configured"


def test_google_login_verifies_token_and_creates_verified_account(client, db_session, monkeypatch):
    _enable_google(monkeypatch)
    import routers.auth as auth_router
    from models import User

    def verify(token, request, audience):
        assert token == "signed-google-id-token"
        assert audience == "test-client.apps.googleusercontent.com"
        return {
            "sub": "google-subject-123",
            "email": "Student.Name@gmail.com",
            "email_verified": True,
            "name": "Google Student",
        }

    monkeypatch.setattr(auth_router.google_id_token, "verify_oauth2_token", verify)
    response = client.post("/auth/google", json={"credential": "signed-google-id-token"})
    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"

    db = db_session()
    # Gmail dots are not significant, so the account is keyed on the canonical
    # form: "Student.Name@gmail.com" would otherwise be a second account with a
    # second daily quota for the same inbox (see email_identity.py).
    user = db.query(User).filter_by(email="studentname@gmail.com").one()
    assert user.is_verified is True
    assert user.name == "Google Student"
    assert user.username
    db.close()

    profile = client.get("/auth/me", headers={"Authorization": f"Bearer {response.json()['access_token']}"})
    assert profile.status_code == 200
    assert profile.json()["email"] == "studentname@gmail.com"


def test_google_owner_login_uses_totp_code_from_json_body(client, db_session, monkeypatch):
    _enable_google(monkeypatch)
    import routers.auth as auth_router
    from admin_security import encrypt_totp_secret, new_totp_secret
    from auth import hash_password
    from models import User

    secret = new_totp_secret()
    db = db_session()
    owner = User(
        email="google-owner@gmail.com", username="google-owner", name="Google Owner",
        hashed_password=hash_password("strong-password"), is_verified=True, role="owner",
        signup_method="google", admin_totp_secret=encrypt_totp_secret(secret), admin_totp_enabled=True,
    )
    db.add(owner)
    db.commit()
    db.close()
    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {
            "sub": "google-owner-subject", "email": "google-owner@gmail.com", "email_verified": True,
        },
    )

    missing = client.post("/auth/google", json={"credential": "signed-token"})
    assert missing.status_code == 401
    assert missing.headers["x-error-code"] == "admin_totp_required"

    # The frontend sends the second factor alongside the retained Google ID
    # token. Keep this as an API contract test without duplicating the TOTP
    # generator already exercised on the password-login path.
    original_verify = auth_router._verify_owner_totp
    monkeypatch.setattr(
        auth_router,
        "_verify_owner_totp",
        lambda user, code, session: True if code == "123456" else original_verify(user, code, session),
    )
    accepted = client.post("/auth/google", json={"credential": "signed-token", "totp_code": "123456"})
    assert accepted.status_code == 200
    claims = jwt.decode(accepted.json()["access_token"], "test-secret-do-not-use-in-prod", algorithms=["HS256"])
    assert claims["mfa"] is True


def test_google_login_rejects_unverified_or_non_gmail_identity(client, monkeypatch):
    _enable_google(monkeypatch)
    import routers.auth as auth_router

    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {
            "sub": "subject", "email": "student@gmail.com", "email_verified": False,
        },
    )
    unverified = client.post("/auth/google", json={"credential": "valid-signature"})
    assert unverified.status_code == 401
    assert unverified.headers["x-error-code"] == "google_invalid_token"

    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {
            "sub": "subject", "email": "student@example.org", "email_verified": True,
        },
    )
    unsupported = client.post("/auth/google", json={"credential": "valid-signature"})
    assert unsupported.status_code == 403
    assert unsupported.headers["x-error-code"] == "google_email_unsupported"


def test_google_login_verifier_failure_is_generic(client, monkeypatch):
    _enable_google(monkeypatch)
    import routers.auth as auth_router

    def reject(*args, **kwargs):
        raise ValueError("detailed provider validation error must not leak")

    monkeypatch.setattr(auth_router.google_id_token, "verify_oauth2_token", reject)
    response = client.post("/auth/google", json={"credential": "invalid-token"})
    assert response.status_code == 401
    assert response.headers["x-error-code"] == "google_invalid_token"
    assert "detailed provider" not in response.text


def test_google_login_verifies_existing_unverified_account(client, db_session, monkeypatch):
    _enable_google(monkeypatch)
    import routers.auth as auth_router
    from models import User

    client.post("/auth/register", json={"name": "Existing Student", "email": "existing@gmail.com", "password": "hunter22"})
    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {
            "sub": "subject", "email": "existing@gmail.com", "email_verified": True,
        },
    )
    response = client.post("/auth/google", json={"credential": "verified-token"})
    assert response.status_code == 200

    db = db_session()
    user = db.query(User).filter_by(email="existing@gmail.com").one()
    assert user.is_verified is True
    assert user.verification_code is None
    db.close()


def test_google_sign_in_invalidates_pre_existing_password(client, db_session, monkeypatch):
    """An attacker who pre-registers the victim's address must lose the password.

    The attacker creates the account first with a password only they know.
    It stays unverified (the confirmation code went to the victim's inbox),
    so password login is blocked — until the real owner signs in with
    Google, which proves mailbox control and promotes the account to
    verified. Without replacing the password at that moment, the attacker's
    password starts working on the now-verified account: a pre-hijack.
    Google sign-in must replace it with an unknown value, exactly as a
    Google-created account starts, and drop any pending reset code.
    """
    _enable_google(monkeypatch)
    import routers.auth as auth_router

    client.post("/auth/register", json={
        "name": "Victim", "email": "victim@gmail.com", "password": "attacker-pass",
    })
    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {
            "sub": "subject", "email": "victim@gmail.com", "email_verified": True,
        },
    )
    response = client.post("/auth/google", json={"credential": "verified-token"})
    assert response.status_code == 200

    # The real owner's Google session works...
    profile = client.get(
        "/auth/me", headers={"Authorization": f"Bearer {response.json()['access_token']}"}
    )
    assert profile.status_code == 200

    # ...but the attacker's pre-registered password no longer does.
    login = client.post(
        "/auth/login", data={"email": "victim@gmail.com", "password": "attacker-pass"}
    )
    assert login.status_code == 401


def test_google_sign_in_preserves_verified_password_and_sessions(client, db_session, monkeypatch):
    """F-001 regression: a verified email/password user linking Google keeps
    their password and their other sessions — on the first AND second Google
    sign-in. (Previously every Google login rotated the password because
    signup_method was never updated to "google".)"""
    _enable_google(monkeypatch)
    import routers.auth as auth_router
    from conftest import delivered_code
    from models import User

    client.post("/auth/register", json={"name": "Vera", "email": "verifiedlink@gmail.com", "password": "my-password-1"})
    client.post("/auth/verify", json={"email": "verifiedlink@gmail.com", "code": delivered_code("verifiedlink@gmail.com")})
    first = client.post("/auth/login", data={"email": "verifiedlink@gmail.com", "password": "my-password-1"})
    assert first.status_code == 200
    first_token = first.json()["access_token"]
    db = db_session()
    original_hash = db.query(User).filter_by(email="verifiedlink@gmail.com").one().hashed_password
    db.close()

    monkeypatch.setattr(
        auth_router.google_id_token,
        "verify_oauth2_token",
        lambda *args, **kwargs: {"sub": "subject", "email": "verifiedlink@gmail.com", "email_verified": True},
    )

    google_first = client.post("/auth/google", json={"credential": "verified-token"})
    assert google_first.status_code == 200, google_first.text

    db = db_session()
    user = db.query(User).filter_by(email="verifiedlink@gmail.com").one()
    assert user.hashed_password == original_hash
    assert user.signup_method == "google"
    db.close()
    # Pre-Google session survives; password login still works.
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {first_token}"}).status_code == 200
    assert client.post("/auth/login", data={"email": "verifiedlink@gmail.com", "password": "my-password-1"}).status_code == 200

    # Second Google sign-in: still no rotation.
    assert client.post("/auth/google", json={"credential": "verified-token"}).status_code == 200
    assert client.post("/auth/login", data={"email": "verifiedlink@gmail.com", "password": "my-password-1"}).status_code == 200
