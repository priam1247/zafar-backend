from datetime import datetime, timedelta, timezone

from conftest import auth_headers, delivered_code, sent_codes


def test_register_creates_unverified_user(client, db_session):
    resp = client.post("/auth/register", json={"name": "Test Student", "email": "new@gmail.com", "password": "hunter22"})
    assert resp.status_code == 201
    assert resp.json()["email"] == "new@gmail.com"

    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "new@gmail.com").first()
    assert user is not None
    assert user.is_verified is False
    # Stored as a digest, never the spendable six digits (L-7).
    assert user.verification_code is not None
    assert user.verification_code.startswith("sha256:")
    assert len(user.verification_code) > 32
    db.close()


def test_register_rejects_non_gmail(client):
    resp = client.post("/auth/register", json={"name": "Test Student", "email": "new@yahoo.com", "password": "hunter22"})
    assert resp.status_code == 422


def test_register_existing_verified_email_rejected(client, db_session):
    client.post("/auth/register", json={"name": "Test Student", "email": "dup@gmail.com", "password": "hunter22"})
    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "dup@gmail.com").first()
    user.is_verified = True
    db.commit()
    db.close()

    resp = client.post("/auth/register", json={"name": "Test Student", "email": "dup@gmail.com", "password": "other123"})
    assert resp.status_code == 409
    assert resp.headers["x-error-code"] == "verified"


def test_register_existing_unverified_email_is_indistinguishable(client, db_session):
    """H5-1: re-registering a pending address must not reveal that it exists.

    It used to answer 409/unverified while a new signup answered 201, which made
    /auth/register a free account-existence oracle and undid the enumeration-safe
    design of /auth/forgot-password. Now both say "Code sent", and the real owner
    still gets a working code.
    """
    fresh = client.post(
        "/auth/register", json={"name": "Test Student", "email": "retry@gmail.com", "password": "first-pass"}
    )
    again = client.post(
        "/auth/register", json={"name": "Test Student", "email": "retry@gmail.com", "password": "second-pass"}
    )
    assert again.status_code == fresh.status_code == 201
    assert again.json() == fresh.json()
    assert "x-error-code" not in again.headers

    # Still exactly one account, still pending: re-registering is not a reset.
    from models import User
    db = db_session()
    rows = db.query(User).filter(User.email == "retry@gmail.com").all()
    assert len(rows) == 1
    assert rows[0].is_verified is False
    db.close()

    # And the resend actually went out, so the owner is not stuck.
    delivered = sent_codes["retry@gmail.com"]
    assert len(delivered) == 2
    assert client.post(
        "/auth/verify", json={"email": "retry@gmail.com", "code": delivered[-1]}
    ).status_code == 200


def test_verify_wrong_code_rejected(client):
    client.post("/auth/register", json={"name": "Test Student", "email": "wrongcode@gmail.com", "password": "hunter22"})
    resp = client.post("/auth/verify", json={"email": "wrongcode@gmail.com", "code": "000000"})
    assert resp.status_code == 400


def test_verify_expired_code_does_not_500(client, db_session):
    """
    Regression test for the naive/aware datetime bug: SQLite returns naive
    datetimes, datetime.now(timezone.utc) is aware. Comparing them directly
    used to raise a TypeError (surfacing as a 500), instead of the intended
    400 "expired" response.
    """
    client.post("/auth/register", json={"name": "Test Student", "email": "expired@gmail.com", "password": "hunter22"})

    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "expired@gmail.com").first()
    code = delivered_code(user.email)
    # Simulate what SQLite actually hands back: a naive datetime, in the past.
    user.code_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
    db.commit()
    db.close()

    resp = client.post("/auth/verify", json={"email": "expired@gmail.com", "code": code})
    assert resp.status_code == 400
    assert "expired" in resp.json()["detail"].lower()


def test_verify_then_login_succeeds(client, db_session):
    client.post("/auth/register", json={"name": "Test Student", "email": "login@gmail.com", "password": "hunter22"})
    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "login@gmail.com").first()
    code = delivered_code(user.email)
    db.close()

    client.post("/auth/verify", json={"email": "login@gmail.com", "code": code})
    resp = client.post("/auth/login", data={"email": "login@gmail.com", "password": "hunter22"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_accepts_every_gmail_alias_spelling(client, db_session):
    """A registered Gmail identity must be reachable by every spelling that
    delivers to the same inbox: Gmail ignores dots and +tags, and
    googlemail.com is the same domain. register() canonicalizes the stored
    address, so login has to canonicalize the typed one too — otherwise a
    dotted Gmail user can register and then never sign in (A-21).
    """
    client.post("/auth/register", json={
        "name": "Grace Banda", "email": "grace.banda@gmail.com", "password": "hunter22",
    })
    from models import User

    db = db_session()
    user = db.query(User).filter(User.email == "gracebanda@gmail.com").first()
    assert user is not None
    user.is_verified = True
    db.commit()
    db.close()

    for spelling in (
        "grace.banda@gmail.com",
        "gracebanda@gmail.com",
        "grace.banda+notes@gmail.com",
        "gracebanda+notes@gmail.com",
        "grace.banda@googlemail.com",
        "Grace.Banda@Gmail.com",
    ):
        resp = client.post("/auth/login", data={"email": spelling, "password": "hunter22"})
        assert resp.status_code == 200, spelling


def test_login_rate_limiter_keys_on_the_canonical_identity(client, db_session):
    """Every alias of one inbox shares a single guess budget (A-22).

    The limiter must be keyed on the canonical form, not the typed spelling:
    otherwise `victim@gmail.com`, `v.ictim@gmail.com` and `victim+1@gmail.com`
    each get a fresh 10-per-minute bucket for the same mailbox.
    """
    client.post("/auth/register", json={
        "name": "Grace Banda", "email": "grace.banda@gmail.com", "password": "hunter22",
    })

    for _ in range(10):
        client.post("/auth/login", data={
            "email": "grace.banda@gmail.com", "password": "wrong-password",
        })

    # A different spelling of the same inbox must hit the same exhausted bucket.
    resp = client.post("/auth/login", data={
        "email": "gracebanda+1@gmail.com", "password": "hunter22",
    })
    assert resp.status_code == 429
    assert resp.headers["x-error-code"] == "rate_limited"


def test_login_blocked_before_verification(client):
    client.post("/auth/register", json={"name": "Test Student", "email": "unverified@gmail.com", "password": "hunter22"})
    resp = client.post("/auth/login", data={"email": "unverified@gmail.com", "password": "hunter22"})
    assert resp.status_code == 403


def test_login_wrong_password_rejected(client, db_session):
    client.post("/auth/register", json={"name": "Test Student", "email": "wrongpw@gmail.com", "password": "hunter22"})
    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "wrongpw@gmail.com").first()
    user.is_verified = True
    db.commit()
    db.close()

    resp = client.post("/auth/login", data={"email": "wrongpw@gmail.com", "password": "nope"})
    assert resp.status_code == 401


def test_resend_issues_new_code(client, db_session):
    client.post("/auth/register", json={"name": "Test Student", "email": "resend@gmail.com", "password": "hunter22"})
    resp = client.post("/auth/resend", json={"email": "resend@gmail.com"})
    assert resp.status_code == 200

    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "resend@gmail.com").first()
    # Stored as a digest, never the spendable six digits (L-7).
    assert user.verification_code is not None
    assert user.verification_code.startswith("sha256:")
    assert len(user.verification_code) > 32
    assert user.code_expires_at is not None
    db.close()


def test_resend_answers_uniformly_for_verified_unknown_and_real(client, db_session):
    """F-004: resend must not be a status oracle — a verified account, an
    unknown address, and a genuine resend all answer the same 200."""
    client.post("/auth/register", json={"name": "Test Student", "email": "already@gmail.com", "password": "hunter22"})
    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "already@gmail.com").first()
    user.is_verified = True
    db.commit()
    db.close()

    verified_resp = client.post("/auth/resend", json={"email": "already@gmail.com"})
    assert verified_resp.status_code == 200

    unknown_resp = client.post("/auth/resend", json={"email": "nobody-resend@gmail.com"})
    assert unknown_resp.status_code == 200
    assert unknown_resp.json() == verified_resp.json()


def test_login_token_contains_stable_user_claims(client, db_session):
    client.post("/auth/register", json={"name": "Claim Test", "email": "claims@gmail.com", "password": "hunter22"})
    from models import User
    from jose import jwt
    import config

    db = db_session()
    user = db.query(User).filter(User.email == "claims@gmail.com").first()
    user.is_verified = True
    db.commit()
    user_id, username, user_name = user.id, user.username, user.name
    db.close()

    response = client.post("/auth/login", data={"email": "claims@gmail.com", "password": "hunter22"})
    token = response.json()["access_token"]
    claims = jwt.decode(token, config.settings.jwt_secret_key, algorithms=[config.settings.jwt_algorithm])
    assert claims["sub"] == username
    assert claims["uid"] == user_id
    # L-8: no PII in a bearer token; /auth/me is where display fields live.
    assert "name" not in claims
    assert "email" not in claims
    me = client.get("/auth/me", headers=auth_headers(token)).json()
    assert me["name"] == user_name
    assert me["email"] == "claims@gmail.com"


def test_wrong_verification_codes_never_lock_the_account(client):
    """A mistyped code is just a 400, however many times it happens.

    There used to be a five-attempt budget: after it, the only way in was to
    request a fresh code, which spent another email slot. On a phone keyboard a
    six-digit code is easy to mistype three or four times.
    """
    client.post("/auth/register", json={"name": "Attempt Test", "email": "attempts@gmail.com", "password": "hunter22"})
    for _ in range(8):
        response = client.post(
            "/auth/verify",
            json={"email": "attempts@gmail.com", "code": "000000"},
            headers={"Origin": "https://studymw.netlibrary.dpdns.org"},
        )
        assert response.status_code == 400
        assert response.headers["x-error-code"] == "code_invalid"
    # Still no lockout, and the real code still works.
    from conftest import delivered_code

    good = delivered_code("attempts@gmail.com")
    assert client.post(
        "/auth/verify", json={"email": "attempts@gmail.com", "code": good}
    ).status_code == 200


def test_register_spends_bcrypt_work_even_for_existing_accounts(client, monkeypatch):
    """L-17/H5-1: the timing channel, not just the status code.

    A missing account used to skip hash_password() entirely and answer ~50ms
    faster than a new one — an oracle that survived fixing the status code.
    """
    import auth as auth_module
    import routers.auth as auth_router

    calls = {"n": 0}
    real_hash = auth_module.hash_password

    def counting_hash(password):
        calls["n"] += 1
        return real_hash(password)

    monkeypatch.setattr(auth_router, "hash_password", counting_hash)

    client.post("/auth/register", json={"name": "T", "email": "timing@gmail.com", "password": "hunter22"})
    assert calls["n"] == 1  # new account hashed
    client.post("/auth/register", json={"name": "T", "email": "timing@gmail.com", "password": "hunter22"})
    assert calls["n"] == 2  # existing account still hashed


def test_verification_and_reset_codes_are_never_stored_in_cleartext(client, db_session):
    """L-7: a DB read must not hand out spendable codes."""
    client.post("/auth/register", json={"name": "T", "email": "clear@gmail.com", "password": "hunter22"})
    verification = delivered_code("clear@gmail.com")

    from models import User
    db = db_session()
    user = db.query(User).filter_by(email="clear@gmail.com").one()
    assert user.verification_code != verification
    assert verification not in (user.verification_code or "")
    db.close()

    # Reset codes only go to verified accounts, so verify first.
    assert client.post(
        "/auth/verify", json={"email": "clear@gmail.com", "code": verification}
    ).status_code == 200
    client.post("/auth/forgot-password", json={"email": "clear@gmail.com"})
    reset = delivered_code("clear@gmail.com")
    assert reset != verification
    db = db_session()
    user = db.query(User).filter_by(email="clear@gmail.com").one()
    assert user.reset_code != reset
    assert reset not in (user.reset_code or "")
    db.close()

    # Both digests still verify, so hashing did not break the flows.
    assert client.post("/auth/reset-password", json={
        "email": "clear@gmail.com", "code": reset, "new_password": "brand-new-pass",
    }).status_code == 200


def test_legacy_cleartext_code_still_verifies(client, db_session):
    """Deploying the hash must not strand anyone with a code already emailed."""
    client.post("/auth/register", json={"name": "T", "email": "legacy@gmail.com", "password": "hunter22"})

    from models import User
    db = db_session()
    user = db.query(User).filter_by(email="legacy@gmail.com").one()
    user.verification_code = "424242"  # what a pre-migration row looks like
    db.commit()
    db.close()

    assert client.post(
        "/auth/verify", json={"email": "legacy@gmail.com", "code": "424242"}
    ).status_code == 200


def test_expired_code_is_burned_not_left_as_a_valid_target(client, db_session):
    """L-22: the right code, too late, must not stay live.

    It used to raise "expired" and leave the stored code untouched, so the TTL
    ended the window for a *user* but not the lifetime of a leaked secret.
    """
    client.post("/auth/register", json={"name": "T", "email": "burn@gmail.com", "password": "hunter22"})
    code = delivered_code("burn@gmail.com")

    from models import User
    db = db_session()
    user = db.query(User).filter_by(email="burn@gmail.com").one()
    user.code_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
    db.commit()
    db.close()

    expired = client.post("/auth/verify", json={"email": "burn@gmail.com", "code": code})
    assert expired.status_code == 400
    assert expired.headers["x-error-code"] == "code_expired"

    db = db_session()
    user = db.query(User).filter_by(email="burn@gmail.com").one()
    assert user.verification_code is None
    db.close()

    # Retrying the same (formerly correct) code gets nowhere: the code is gone.
    again = client.post("/auth/verify", json={"email": "burn@gmail.com", "code": code})
    assert again.status_code == 400
    assert again.headers["x-error-code"] == "code_invalid"

    # A resend is the intended recovery and restores a usable code.
    assert client.post("/auth/resend", json={"email": "burn@gmail.com"}).status_code == 200
    assert client.post(
        "/auth/verify", json={"email": "burn@gmail.com", "code": delivered_code("burn@gmail.com")}
    ).status_code == 200


def test_expired_reset_code_is_burned(client, db_session):
    client.post("/auth/register", json={"name": "T", "email": "burnreset@gmail.com", "password": "hunter22"})
    client.post("/auth/verify", json={"email": "burnreset@gmail.com", "code": delivered_code("burnreset@gmail.com")})
    client.post("/auth/forgot-password", json={"email": "burnreset@gmail.com"})
    reset = delivered_code("burnreset@gmail.com")

    from models import User
    db = db_session()
    user = db.query(User).filter_by(email="burnreset@gmail.com").one()
    user.reset_code_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
    db.commit()
    db.close()

    expired = client.post("/auth/reset-password", json={
        "email": "burnreset@gmail.com", "code": reset, "new_password": "brand-new-pass",
    })
    assert expired.status_code == 400
    db = db_session()
    user = db.query(User).filter_by(email="burnreset@gmail.com").one()
    assert user.reset_code is None
    db.close()


def test_access_token_lifetime_is_hours_not_a_week(client):
    """H5-3: a stateless 7-day bearer token on a shared lab PC is a liability."""
    from config import settings

    # A developer's .env may pin the old value; the default must be the safe one.
    from config import Settings
    assert Settings.model_fields["jwt_expire_minutes"].default <= 720
    assert settings.jwt_expire_minutes <= 720, "access tokens must not live for days"
    client.post("/auth/register", json={"name": "T", "email": "ttl@gmail.com", "password": "hunter22"})
    client.post("/auth/verify", json={"email": "ttl@gmail.com", "code": delivered_code("ttl@gmail.com")})
    token = client.post("/auth/login", data={"email": "ttl@gmail.com", "password": "hunter22"}).json()["access_token"]

    from jose import jwt
    claims = jwt.get_unverified_claims(token)
    lifetime_minutes = (claims["exp"] - claims["iat"]) / 60
    assert round(lifetime_minutes) == settings.jwt_expire_minutes


def test_refresh_is_only_allowed_late_in_a_tokens_life(client, db_session):
    """A stolen token must not be refreshable into an endless session."""
    client.post("/auth/register", json={"name": "T", "email": "refresh@gmail.com", "password": "hunter22"})
    client.post("/auth/verify", json={"email": "refresh@gmail.com", "code": delivered_code("refresh@gmail.com")})
    token = client.post("/auth/login", data={"email": "refresh@gmail.com", "password": "hunter22"}).json()["access_token"]

    early = client.post("/auth/refresh", headers=auth_headers(token))
    assert early.status_code == 400
    assert early.headers["x-error-code"] == "refresh_not_due"

    # Age the token past the refresh threshold by re-minting it with an old iat.
    from datetime import timedelta
    from jose import jwt
    from config import settings  # noqa: F811 - local import shadowing module-level use
    from models import User
    db = db_session()
    user = db.query(User).filter_by(email="refresh@gmail.com").one()
    old_iat = datetime.now(timezone.utc) - timedelta(
        minutes=settings.jwt_refresh_after_minutes + 5
    )
    aged = jwt.encode(
        {"sub": user.username, "uid": user.id, "iat": old_iat.timestamp(),
         "exp": datetime.now(timezone.utc) + timedelta(minutes=60)},
        settings.jwt_secret_key, algorithm=settings.jwt_algorithm,
    )
    db.close()

    late = client.post("/auth/refresh", headers=auth_headers(aged))
    assert late.status_code == 200
    renewed = jwt.get_unverified_claims(late.json()["access_token"])
    assert renewed["uid"] == user.id
    # The new token starts its own (short) life rather than inheriting the old exp.
    assert renewed["iat"] > old_iat.timestamp()
    # Frozen handover MUST #24: the role claim rides every token the
    # frontend's first-paint fallback reads — login and refresh alike —
    # always the server's effective role for the row.
    assert jwt.get_unverified_claims(token)["role"] == "student"
    assert renewed["role"] == "student"


def test_login_accepts_the_username_form_field(client):
    """Frozen handover MUST #27: the frontend posts the identifier as both
    `username` and `email`; a username-only form must work too."""
    from jose import jwt

    client.post("/auth/register", json={"name": "T", "email": "usernameform@gmail.com", "password": "hunter22"})
    client.post("/auth/verify", json={"email": "usernameform@gmail.com", "code": delivered_code("usernameform@gmail.com")})

    signed_in = client.post("/auth/login", data={
        "username": "usernameform@gmail.com", "password": "hunter22",
    })
    assert signed_in.status_code == 200, signed_in.text
    assert jwt.get_unverified_claims(signed_in.json()["access_token"])["role"] == "student" 


def test_verify_failure_is_uniform_and_code_dies_at_attempt_ceiling(client, db_session, monkeypatch):
    """F-003/F-004: /auth/verify must not be an enumeration oracle, and a
    6-digit code must die after VERIFY_MAX_ATTEMPTS wrong guesses."""
    import routers.auth as auth_router
    from conftest import delivered_code

    # The ceiling logic is under test here, not the 10/min limiter.
    monkeypatch.setattr(auth_router, "limit_request", lambda *args, **kwargs: None)

    client.post("/auth/register", json={"name": "Vera", "email": "verifyceil@gmail.com", "password": "pass1234"})
    real_code = delivered_code("verifyceil@gmail.com")
    wrong = "000000" if real_code != "000000" else "111111"

    # Unknown address: identical response to a wrong code on a real account.
    unknown = client.post("/auth/verify", json={"email": "nobody-ceil@gmail.com", "code": wrong})
    assert unknown.status_code == 400
    assert unknown.headers["x-error-code"] == "code_invalid"

    for _ in range(auth_router.VERIFY_MAX_ATTEMPTS):
        attempt = client.post("/auth/verify", json={"email": "verifyceil@gmail.com", "code": wrong})
        assert attempt.status_code == 400
        assert attempt.headers["x-error-code"] == "code_invalid"

    # Ceiling reached: even the genuine code is dead now.
    dead = client.post("/auth/verify", json={"email": "verifyceil@gmail.com", "code": real_code})
    assert dead.status_code == 400
    assert dead.headers["x-error-code"] == "code_invalid"

    # A fresh code via resend works again; already-verified answers uniformly.
    assert client.post("/auth/resend", json={"email": "verifyceil@gmail.com"}).status_code == 200
    fresh = delivered_code("verifyceil@gmail.com")
    assert client.post("/auth/verify", json={"email": "verifyceil@gmail.com", "code": fresh}).status_code == 200
    again = client.post("/auth/verify", json={"email": "verifyceil@gmail.com", "code": fresh})
    assert again.status_code == 400
    assert again.headers["x-error-code"] == "code_invalid"


def test_failed_code_send_never_kills_the_previous_code(client, monkeypatch):
    """F-006: delivery happens before the stored code is replaced, and a
    delivery failure is reported honestly (503), never as a false 201."""
    import email_utils
    import routers.auth as auth_router
    from conftest import delivered_code

    monkeypatch.setattr(auth_router, "limit_request", lambda *args, **kwargs: None)
    client.post("/auth/register", json={"name": "Rex", "email": "keepcode@gmail.com", "password": "pass1234"})
    original = delivered_code("keepcode@gmail.com")

    def fail(_email, _code):
        raise email_utils.EmailDeliveryError("smtp down")

    monkeypatch.setattr(email_utils, "send_code", fail)
    assert client.post("/auth/resend", json={"email": "keepcode@gmail.com"}).status_code == 503
    again = client.post("/auth/register", json={"name": "Rex", "email": "keepcode@gmail.com", "password": "pass1234"})
    assert again.status_code == 503
    assert again.headers["x-error-code"] == "email_delivery_failed"
    # The previously issued code still verifies.
    assert client.post("/auth/verify", json={"email": "keepcode@gmail.com", "code": original}).status_code == 200


def test_resend_is_cooldown_limited_per_recipient(client):
    """F-002: resend is throttled per address — a second immediate resend
    is a 429, not another email."""
    client.post("/auth/register", json={"name": "Cool", "email": "cooldown@gmail.com", "password": "pass1234"})
    assert client.post("/auth/resend", json={"email": "cooldown@gmail.com"}).status_code == 200
    blocked = client.post("/auth/resend", json={"email": "cooldown@gmail.com"})
    assert blocked.status_code == 429
    assert blocked.headers["x-error-code"] == "rate_limited"


def test_password_reset_is_not_brute_forceable_after_removing_the_attempt_ceiling(client, db_session, monkeypatch):
    """The old five-guesses-per-code limit is gone; this replaces it.

    Removing it outright would let a script guess a 6-digit reset code without
    bound, and asking for a fresh code reset the counter anyway. Now the budget is
    rolling per account and is independent of code length.
    """
    import routers.auth as auth_router
    from conftest import delivered_code
    from models import User

    client.post("/auth/register", json={"name": "Reset", "email": "brute@gmail.com", "password": "pass1234"})
    db = db_session()
    user = db.query(User).filter_by(email="brute@gmail.com").one()
    user.is_verified = True
    db.commit()
    db.close()

    # The rolling budget is under test here, not the per-minute limiter
    # (which would cap the guessing run before the budget ever trips).
    monkeypatch.setattr(auth_router, "limit_request", lambda *args, **kwargs: None)

    client.post("/auth/forgot-password", json={"email": "brute@gmail.com"})
    real_code = delivered_code("brute@gmail.com")
    wrong = "000000" if real_code != "000000" else "111111"

    # A handful of mistakes is normal and must not lock anyone out.
    for _ in range(5):
        attempt = client.post("/auth/reset-password", json={
            "email": "brute@gmail.com", "code": wrong, "new_password": "another-pass",
        })
        assert attempt.status_code == 400, attempt.text

    # Keep going past the rolling budget.
    statuses = []
    for _ in range(auth_router.RESET_LOCKOUT_ATTEMPTS + 5):
        statuses.append(client.post("/auth/reset-password", json={
            "email": "brute@gmail.com", "code": wrong, "new_password": "another-pass",
        }).status_code)
    assert 429 in statuses, "a sustained guessing run must be stopped"

    # Wrong guesses are refused 429 while the budget is spent, with
    # Retry-After counting down the *remaining* window.
    still_locked = client.post("/auth/reset-password", json={
        "email": "brute@gmail.com", "code": wrong, "new_password": "another-pass",
    })
    assert still_locked.status_code == 429
    assert still_locked.headers["x-error-code"] == "too_many_attempts"
    assert 0 < int(still_locked.headers["retry-after"]) <= 6 * 3600

    # The genuine code is NEVER refused because of someone else's guesses:
    # an attacker must not be able to deny recovery to the account owner.
    fixed = client.post("/auth/reset-password", json={
        "email": "brute@gmail.com", "code": real_code, "new_password": "correct-horse",
    })
    assert fixed.status_code == 200, fixed.text
    assert client.post("/auth/login", data={
        "email": "brute@gmail.com", "password": "correct-horse",
    }).status_code == 200


def test_requesting_a_new_reset_code_does_not_refill_the_wrong_code_budget(client, db_session, monkeypatch):
    """A-5: the rolling budget is per account, not per code.

    `docs/LIMITS.md` §3 promises that requesting a fresh code does not reset
    the budget, but `forgot_password` used to zero `reset_attempts` on every
    mint. A fresh code does make earlier guesses worthless — yet random
    guesses against successive codes still accumulate, so minting must not
    hand back a fresh budget either: spend 24 guesses, mint, and the next
    wrong guess must lock the account (wrong guesses are then refused 429; the genuine new code still works).
    """
    import routers.auth as auth_router
    from conftest import delivered_code
    from models import User

    monkeypatch.setattr(auth_router, "limit_request", lambda *args, **kwargs: None)

    client.post("/auth/register", json={"name": "Reset", "email": "budgetrefill@gmail.com", "password": "pass1234"})
    db = db_session()
    user = db.query(User).filter_by(email="budgetrefill@gmail.com").one()
    user.is_verified = True
    db.commit()
    db.close()

    client.post("/auth/forgot-password", json={"email": "budgetrefill@gmail.com"})
    first_code = delivered_code("budgetrefill@gmail.com")
    first_wrong = "000000" if first_code != "000000" else "111111"
    for _ in range(auth_router.RESET_LOCKOUT_ATTEMPTS - 1):
        attempt = client.post("/auth/reset-password", json={
            "email": "budgetrefill@gmail.com", "code": first_wrong, "new_password": "another-pass",
        })
        assert attempt.status_code == 400, attempt.text

    # Minting a fresh code must leave the spent budget spent.
    client.post("/auth/forgot-password", json={"email": "budgetrefill@gmail.com"})
    db = db_session()
    user = db.query(User).filter_by(email="budgetrefill@gmail.com").one()
    assert user.reset_attempts == auth_router.RESET_LOCKOUT_ATTEMPTS - 1
    db.close()

    second_code = delivered_code("budgetrefill@gmail.com")
    second_wrong = "000000" if second_code != "000000" else "111111"
    assert client.post("/auth/reset-password", json={
        "email": "budgetrefill@gmail.com", "code": second_wrong, "new_password": "another-pass",
    }).status_code == 400

    # Budget exhausted across the mint: further wrong guesses are refused,
    # but the genuine new code still resets the password.
    over = client.post("/auth/reset-password", json={
        "email": "budgetrefill@gmail.com", "code": second_wrong, "new_password": "another-pass",
    })
    assert over.status_code == 429
    assert over.headers["x-error-code"] == "too_many_attempts"
    fixed = client.post("/auth/reset-password", json={
        "email": "budgetrefill@gmail.com", "code": second_code, "new_password": "correct-horse",
    })
    assert fixed.status_code == 200, fixed.text


def test_login_response_carries_server_token_timing(client, db_session):
    """AU09: clients schedule refresh from the server's own values, not a
    guessed fraction of token lifetime that diverges when config moves."""
    import config

    client.post("/auth/register", json={"name": "Timing", "email": "timing@gmail.com", "password": "hunter22"})
    from models import User

    db = db_session()
    user = db.query(User).filter(User.email == "timing@gmail.com").first()
    user.is_verified = True
    db.commit()
    db.close()

    resp = client.post("/auth/login", data={"email": "timing@gmail.com", "password": "hunter22"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["expires_in"] == config.settings.jwt_expire_minutes * 60
    assert resp.json()["refresh_after_seconds"] == config.settings.jwt_refresh_after_minutes * 60


def test_self_service_deletion_lifecycle(client, db_session, verified_user_token):
    """DELETE /auth/me: 202 + completes_at; tokens refused everywhere else;
    repeat requests 409 deletion_pending; signing back in cancels it."""
    from datetime import datetime, timedelta, timezone

    from conftest import auth_headers

    headers = auth_headers(verified_user_token)
    resp = client.delete("/auth/me", headers=headers)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["status"] == "pending_deletion"
    delta = datetime.fromisoformat(body["completes_at"]) - datetime.now(timezone.utc)
    assert timedelta(days=6, hours=23) < delta <= timedelta(days=7)

    # Repeat while pending: the documented 409, not a bare 401...
    again = client.delete("/auth/me", headers=headers)
    assert again.status_code == 409
    assert again.headers["x-error-code"] == "deletion_pending"
    # ...but every other route refuses the token now.
    assert client.get("/auth/me", headers=headers).status_code == 401

    # Signing in again (password proof) cancels the deletion.
    login = client.post("/auth/login", data={"email": "student@gmail.com", "password": "hunter22"})
    assert login.status_code == 200, login.text
    assert client.get("/auth/me", headers=headers).status_code == 200

    from models import User

    db = db_session()
    assert db.query(User).filter(User.email == "student@gmail.com").first().deletion_requested_at is None
    db.close()


def test_last_owner_cannot_self_delete(client, db_session):
    from auth import create_access_token
    from conftest import auth_headers
    from models import User

    db = db_session()
    owner = User(
        email="solo-owner@gmail.com", username="solo-owner", name="Owner",
        hashed_password="x", is_verified=True, role="owner",
        admin_totp_enabled=False,
    )
    db.add(owner)
    db.commit()
    token = create_access_token(owner)
    db.close()

    # Owner tokens without MFA are refused by get_current_user before the
    # handler runs; either 403 (MFA gate) is acceptable here -- what must
    # not happen is a 202 that strands the site without an owner. Give the
    # token MFA so the deletion handler itself is what refuses.
    db = db_session()
    owner = db.query(User).filter(User.email == "solo-owner@gmail.com").first()
    owner.admin_totp_enabled = True
    owner.admin_totp_secret = "x"
    db.commit()
    token = create_access_token(owner, mfa_verified=True)
    db.close()

    resp = client.delete("/auth/me", headers=auth_headers(token))
    assert resp.status_code == 409, resp.text
    assert resp.headers["x-error-code"] == "last_owner"
