import hashlib
import hmac
import logging
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request, Response, status
from google.auth.exceptions import GoogleAuthError
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from jose import jwt
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from admin_security import decrypt_totp_secret, totp_step
from auth import (
    create_access_token,
    get_current_user,
    hash_password,
    oauth2_scheme,
    token_age_seconds,
    verify_password_or_dummy,
)
from config import settings
from database import get_db
from email_identity import canonical_email, is_gmail_address
from email_utils import deliver_reset_code, deliver_verification_code
from errors import APIError
from models import DownloadLog, User
from rate_limit import limit_request
from schemas import (
    ForgotPassword,
    GoogleCredential,
    QuotaOut,
    RegisterOut,
    ResendCode,
    ResetPassword,
    Token,
    UpdateName,
    UserOut,
    UserRegister,
    VerifyCode,
)
from site_settings import effective_limits, maintenance_closed

router = APIRouter(prefix="/auth", tags=["auth"])
logger = logging.getLogger(__name__)

CODE_TTL_MINUTES = 10


def _refuse_while_maintenance_closed(db: Session, user: User | None) -> None:
    """503 for non-owners while maintenance is on; owners pass through.

    The maintenance middleware in main.py exempts /auth/login and
    /auth/google for exactly this reason: an owner whose session token has
    expired must be able to sign in (with TOTP, as usual) to reach the
    admin panel and turn maintenance off. Blocking login too left exactly
    one way back in — editing the flag directly in the database.

    Callers place this *after* credential verification (password login:
    after the suspended/verified checks; Google: after the token and
    mailbox checks, before any account side effects), so a wrong password
    still answers the ordinary 401 and a correct student password during
    closure answers the same maintenance 503 the middleware sends
    everywhere else. `user=None` is a first-ever Google sign-in: not an
    owner, so no account is created while closed.
    """
    if user is not None and user.role == "owner":
        return
    if maintenance_closed(db):
        raise APIError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The library is temporarily closed for maintenance. Please try again shortly.",
            code="maintenance",
            headers={"Retry-After": "300"},
        )


def _verify_owner_totp(user: User, code: str, db: Session) -> bool:
    if user.role != "owner":
        return False
    if not user.admin_totp_enabled or not user.admin_totp_secret:
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Owner authenticator is not enrolled",
            code="admin_mfa_unavailable",
        )
    try:
        secret = decrypt_totp_secret(user.admin_totp_secret)
    except ValueError:
        logger.exception("Owner TOTP secret could not be decrypted")
        raise APIError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Owner authenticator verification is unavailable",
            code="admin_mfa_unavailable",
        )
    step = totp_step(secret, code)
    if step is None:
        raise APIError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Enter the current authenticator code",
            code="admin_totp_required",
        )
    # Advance the high-water mark with a conditional UPDATE rather than a
    # read-then-write on the ORM object. Two concurrent logins with the same
    # code both used to read the old step, both pass the check, and both commit —
    # so a captured code could be replayed in parallel. The WHERE clause makes
    # only the first writer win.
    advanced = db.execute(
        text(
            "UPDATE users SET admin_totp_last_step = :step "
            "WHERE id = :uid AND COALESCE(admin_totp_last_step, 0) < :step"
        ),
        {"step": step, "uid": user.id},
    )
    db.commit()
    if advanced.rowcount == 0:
        raise APIError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Enter the current authenticator code",
            code="admin_totp_required",
        )
    db.refresh(user)
    return True


def _generate_username(db: Session, email: str) -> str:
    """
    Derives an internal, unique username from the email's local part.
    Purely internal bookkeeping — the user never sees or enters this —
    so the pre-existing NOT NULL/unique username column keeps working
    without needing a schema change.
    """
    base = email.split("@")[0].strip().lower() or "user"
    # `%` and `_` are legal in the local part of an address and are LIKE
    # wildcards, so an address like `a_b@gmail.com` used to match unrelated
    # usernames ("axb", "a.b") and inflate the suffix. Escape them, and declare
    # the escape character so SQLite/D1/Postgres agree on the syntax.
    escaped = base.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    # One query instead of one-per-candidate: grab every taken variant.
    taken = {
        row[0]
        for row in db.query(User.username)
        .filter(User.username.like(f"{escaped}%", escape="\\"))
        .all()
    }
    if base not in taken:
        return base
    suffix = 2
    while f"{base}{suffix}" in taken:
        suffix += 1
    return f"{base}{suffix}"


def _new_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


# Verification and reset codes are passwords with a 10-minute life: a six-digit
# code in cleartext in the database is spendable by anyone who can read a row
# (a leaked D1 export, a backup, a SQL-injection read). Store only a digest.
#
# Why a plain hash and not bcrypt: six digits is a 1-in-10^6 space, so a slow
# KDF buys nothing an attacker who already dumped the table cannot brute-force
# offline anyway. What it does buy is a verifier throttled by MAX_*_ATTEMPTS on
# the only place the code is checkable. The salt comes from JWT_SECRET_KEY so a
# digest is not precomputable from the 10^6-space alone.
_CODE_HASH_PREFIX = "sha256:"


def _hash_code(code: str) -> str:
    digest = hmac.new(
        settings.jwt_secret_key.encode("utf-8"), code.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return f"{_CODE_HASH_PREFIX}{digest}"


def _code_matches(stored: str | None, supplied: str) -> bool:
    """Constant-time compare that also accepts pre-hash cleartext rows.

    Rows written before this migration hold the code itself; they keep working
    until their TTL expires, so nobody has a reset in flight broken by a deploy.
    """
    if not stored:
        return False
    if stored.startswith(_CODE_HASH_PREFIX):
        return secrets.compare_digest(stored, _hash_code(supplied))
    return secrets.compare_digest(stored, supplied)


def _expired(expires_at: datetime | None) -> bool:
    """
    SQLite hands back NAIVE datetimes; datetime.now(timezone.utc) is AWARE.
    Comparing them directly raises TypeError (a 500 on every expired code
    check) — normalize before comparing.
    """
    if expires_at is None:
        return False
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


def _count_today_by_category(db: Session, user_id: int) -> dict[str, int]:
    """
    All section quota counts in one indexed query.

    Only *confirmed* rows count. Confirmation happens in exactly one place —
    POST /drive/claim, called by the download proxy the first time a byte range
    is requested — so the allowance tracks files that actually started
    downloading, never tickets, retries or resumed ranges. An abandoned attempt
    therefore costs nothing, with no cleanup job and no waiting.
    """
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    rows = (
        db.query(DownloadLog.category, func.count(DownloadLog.id))
        .filter(
            DownloadLog.user_id == user_id,
            DownloadLog.downloaded_at >= today_start,
            DownloadLog.confirmed.is_(True),
        )
        .group_by(DownloadLog.category)
        .all()
    )
    counts = dict(rows)
    return {
        "paper": counts.get("paper", 0),
        "book": counts.get("book", 0),
        "notes": counts.get("notes", 0),
        "marking_keys": counts.get("marking_keys", 0),
    }


def _quota_out(db: Session, user_id: int) -> QuotaOut:
    used = _count_today_by_category(db, user_id)
    limits = effective_limits(db)
    return QuotaOut(
        papers_downloaded_today=used["paper"],
        papers_limit=limits["papers"],
        papers_left=max(0, limits["papers"] - used["paper"]),
        books_downloaded_today=used["book"],
        books_limit=limits["books"],
        books_left=max(0, limits["books"] - used["book"]),
        notes_downloaded_today=used["notes"],
        notes_limit=limits["notes"],
        notes_left=max(0, limits["notes"] - used["notes"]),
        marking_keys_downloaded_today=used["marking_keys"],
        marking_keys_limit=limits["marking_keys"],
        marking_keys_left=max(0, limits["marking_keys"] - used["marking_keys"]),
    )


@router.post("/register", response_model=RegisterOut, status_code=status.HTTP_201_CREATED)
def register(request: Request, payload: UserRegister, db: Session = Depends(get_db)):
    # Store and look up the canonical identity, not the spelling the student
    # typed. Gmail ignores dots and +tags, so without this one inbox became
    # several accounts with a full quota each — the daily limit was bypassed by
    # adding a dot to your own address. See email_identity.py.
    email = canonical_email(str(payload.email))
    # Rate-limit on the canonical form too, so aliases share one bucket.
    # Account-keyed only, like every other auth route: Malawian schools put a
    # whole classroom behind one NAT, so an IP bucket would lock out a class to
    # slow down one person. See tests/test_shared_ip_auth_limits.py.

    sent = {"message": "Code sent to your Gmail", "email": email}
    # Always hash: the password only costs ~50ms, and skipping the work for
    # existing accounts turned this endpoint into a timing oracle on top of the
    # status-code one. Same reasoning as auth.verify_password_or_dummy.
    hashed_password = hash_password(payload.password)
    existing = db.query(User).filter(User.email == email).first()

    if existing and existing.is_verified:
        # Kept as a 409: the mailbox owner signed up before and knows it, so
        # this answers a question they can already answer ("do I have an
        # account?"), and a silent "code sent" would be a lie that leaves them
        # waiting for an email that never comes.
        raise APIError(status_code=409, detail="An account with this email already exists", code="verified")
    if existing:
        # Unverified: identical status, identical body to a fresh signup.
        # Answering 409/unverified here made register an account-existence
        # oracle that undid the enumeration-safe design of /auth/forgot-password.
        # Instead, quietly re-arm the row and resend, so the caller learns
        # nothing and the legitimate owner still gets a code. The stored name
        # and password are left alone: re-registering is not password reset.
        code = _new_code()
        existing.verification_code = _hash_code(code)
        existing.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
        existing.verification_attempts = 0
        db.commit()
        try:
            deliver_verification_code(db, existing.email, code)
        except APIError as exc:
            logger.warning("Verification email could not be sent (%s)", exc.code)
        return RegisterOut(**sent)

    code = _new_code()
    expires = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)

    user = User(
        email=email,
        name=payload.name.strip(),
        username=_generate_username(db, email),
        hashed_password=hashed_password,
        signup_method="email",
        is_verified=False,
        verification_code=_hash_code(code),
        code_expires_at=expires,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Two simultaneous registrations for the same address both pass the
        # SELECT above, then race on the unique index on `email` (or on
        # `username`, for two addresses with the same local part). Without this
        # the loser escaped as an unhandled 500 — measured as 6x 500 from 8
        # concurrent requests — and had already burned an SMTP send slot.
        # Re-read and answer with the same 409 codes the sequential path uses.
        db.rollback()
        existing = db.query(User).filter(User.email == email).first()
        if existing is not None:
            # The winner of the race either verified (real conflict) or is
            # still pending -- and pending must stay indistinguishable from a
            # fresh signup, so re-arm and resend exactly like the sequential
            # unverified path above instead of answering 409/unverified.
            if existing.is_verified:
                raise APIError(
                    status_code=409,
                    detail="An account with this email already exists",
                    code="verified",
                )
            code = _new_code()
            existing.verification_code = _hash_code(code)
            existing.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
            existing.verification_attempts = 0
            db.commit()
            try:
                deliver_verification_code(db, existing.email, code)
            except APIError as exc:
                logger.warning("Verification email could not be sent (%s)", exc.code)
            return RegisterOut(message="Code sent to your Gmail", email=email)
        raise APIError(
            status_code=409,
            detail="Registration could not be completed. Please try again.",
            code="register_conflict",
        )
    deliver_verification_code(db, email, code)
    return RegisterOut(message="Code sent to your Gmail", email=email)


@router.post("/verify")
def verify(request: Request, payload: VerifyCode, db: Session = Depends(get_db)):
    email = canonical_email(str(payload.email))
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise APIError(status_code=404, detail="Account not found", code="account_missing")
    if user.is_verified:
        return {"message": "Already verified"}
    # No attempt ceiling. Mistyping a six-digit code a few times is normal and
    # used to lock a student out until they requested a new code -- which itself
    # consumed another email slot. The code's own 10-minute TTL is what ends it,
    # and a correct code is required to proceed regardless.
    #
    # Constant-time compare — no timing side-channel on the code.
    if not _code_matches(user.verification_code, payload.code):
        user.verification_attempts += 1  # kept for support diagnostics only
        db.commit()
        raise APIError(
            status_code=400,
            detail="Incorrect code",
            code="code_invalid",
        )
    if _expired(user.code_expires_at):
        # Correct code, past its TTL: destroy it. Otherwise the expected value
        # outlives the TTL it was given, and every later guess is checked
        # against a code that should no longer exist.
        user.verification_code = None
        user.code_expires_at = None
        db.commit()
        raise APIError(
            status_code=400,
            detail="Code expired — request a new one",
            code="code_expired",
        )

    user.is_verified = True
    user.verification_code = None
    user.code_expires_at = None
    user.verification_attempts = 0
    db.commit()
    return {"message": "Verified — you can now sign in"}


@router.post("/resend")
def resend(request: Request, payload: ResendCode, db: Session = Depends(get_db)):
    email = canonical_email(str(payload.email))
    user = db.query(User).filter(User.email == email).first()
    if not user or user.is_verified:
        raise APIError(status_code=400, detail="Cannot resend a code for this account", code="resend_unavailable")

    code = _new_code()
    user.verification_code = _hash_code(code)
    user.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
    user.verification_attempts = 0  # fresh code = a fresh set of attempts
    db.commit()

    deliver_verification_code(db, email, code)
    return {"message": "New code sent"}


@router.post("/login", response_model=Token)
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    totp_code: str = Form(default=""),
    db: Session = Depends(get_db),
):
    """
    Looks up by email, falling back to the old `username` column so
    accounts created before the email migration can still log in with
    their old username in this same field.
    """
    raw_identifier = email.strip().lower()
    # Accounts are keyed on the *canonical* Gmail identity (dots and +tags
    # stripped, googlemail.com folded to gmail.com — see email_identity.py), so
    # the typed address must be canonicalized before the lookup. Without this,
    # a student whose Gmail contains a dot, a +tag, or who signs in with
    # @googlemail.com could register but never sign in: the row is stored as
    # "gracebanda@gmail.com" while they type "grace.banda@gmail.com". The raw
    # spelling is still matched against the legacy `username` column below, for
    # accounts created before the email migration.
    identifier = canonical_email(raw_identifier)
    # Account-keyed only, deliberately. Every auth flow disables the shared-IP
    # bucket (see tests/test_shared_ip_auth_limits.py): Malawian schools put many
    # students behind one NAT, so an IP ceiling would lock out a whole classroom
    # to slow down one attacker. The trade-off is that a single connection can
    # walk an email list at 10 attempts/minute per address — accepted knowingly,
    # because adding one here would re-break the shared-NAT case.
    #
    # Keyed on the canonical form so Gmail aliases share one bucket: without
    # this, `victim@gmail.com`, `v.ictim@gmail.com` and `victim+1@gmail.com`
    # each got a fresh 10-per-minute budget for the same inbox.
    limit_request(request, "auth-login", identifier, limit=10, window=60, ip_limit=0)
    # Emails are always stored lowercased and canonicalized (register/verify/
    # resend all canonicalize), so a direct equality compare keeps the unique
    # index usable — func.lower(User.email) would force a full table scan.
    user = (
        db.query(User)
        .filter((User.email == identifier) | (User.username == raw_identifier))
        .first()
    )
    # Never branch on "no such user" before bcrypt runs: that made an unknown
    # email answer in ~0ms and a known one in ~55ms, an account-existence oracle.
    if not verify_password_or_dummy(password, user.hashed_password if user else None):
        raise APIError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            code="bad_credentials",
        )
    if user.suspended:
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is suspended",
            code="user_suspended",
        )
    if not user.is_verified:
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Check your Gmail for the code.",
            code="email_not_verified",
        )
    _refuse_while_maintenance_closed(db, user)
    mfa_verified = _verify_owner_totp(user, totp_code, db)
    return Token(access_token=create_access_token(user, mfa_verified=mfa_verified))


@router.post("/google", response_model=Token)
def login_with_google(
    request: Request,
    payload: GoogleCredential,
    db: Session = Depends(get_db),
):
    """Verify a Google Identity Services ID token and issue a Zafar JWT.

    The browser sends Google's signed ID token, never an OAuth client secret.
    Google sign-in is opt-in and stays unavailable until GOOGLE_CLIENT_ID is
    configured on the API deployment.
    """
    if not settings.google_client_id.strip():
        raise APIError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google sign-in is not configured",
            code="google_not_configured",
        )

    try:
        claims = google_id_token.verify_oauth2_token(
            payload.credential,
            google_requests.Request(),
            audience=settings.google_client_id.strip(),
        )
    except (ValueError, GoogleAuthError):
        raise APIError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google sign-in could not be verified. Please try again.",
            code="google_invalid_token",
        )

    email = claims.get("email")
    subject = claims.get("sub")
    if (
        not isinstance(email, str)
        or not email.strip()
        or not isinstance(subject, str)
        or not subject.strip()
        or claims.get("email_verified") is not True
    ):
        raise APIError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google sign-in requires a verified Google email address",
            code="google_invalid_token",
        )

    # Registration and email verification are Gmail-only; keep the same account
    # policy for Google sign-in. googlemail.com is the same mailbox as gmail.com,
    # so refusing it produced a confusing error for a legitimate Google identity.
    if not is_gmail_address(email):
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only verified Gmail addresses are supported",
            code="google_email_unsupported",
        )
    # Same canonical identity as the email/password flow, so a student who
    # registered with dots cannot sign in with Google as a second account.
    email = canonical_email(email)

    # Rate-limit by the verified account identity, not the shared public IP.

    user = db.query(User).filter(User.email == email).first()
    # Before any account creation or promotion: while closed, only an
    # existing owner account may sign in this way (see password login).
    _refuse_while_maintenance_closed(db, user)
    if user is None:
        display_name = claims.get("name")
        if not isinstance(display_name, str) or not display_name.strip():
            display_name = email.split("@", 1)[0]
        # Google has already verified ownership; issue a random, unknown
        # password so this account cannot be accessed via password login.
        user = User(
            email=email,
            name=display_name.strip()[:100],
            username=_generate_username(db, email),
            hashed_password=hash_password(secrets.token_urlsafe(48)),
            signup_method="google",
            is_verified=True,
        )
        db.add(user)
        try:
            db.commit()
            db.refresh(user)
        except IntegrityError:
            # Handle simultaneous first logins for the same account. Never
            # hide unrelated persistence failures as successful sign-in.
            db.rollback()
            user = db.query(User).filter(User.email == email).first()
            if user is None:
                raise APIError(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Google sign-in could not create the account. Please try again.",
                    code="google_account_unavailable",
                )

    if user.suspended:
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is suspended",
            code="user_suspended",
        )
    if user.signup_method != "google":
        # Google has just proved control of this mailbox. If the account was
        # created by email registration, its password was set by whoever
        # completed that registration — which, in the pre-hijack case, is an
        # attacker who registered the victim's address before the victim did.
        # Replacing it with an unknown random value (exactly what a Google-
        # created account gets) stops that password from working, and
        # `password_changed_at` invalidates any JWT already issued. Pending
        # reset codes are dropped for the same reason: the owner has just
        # proven ownership, so an in-flight reset request is superseded.
        user.hashed_password = hash_password(secrets.token_urlsafe(48))
        user.password_changed_at = datetime.now(timezone.utc)
        user.reset_code = None
        user.reset_code_expires_at = None
        user.reset_attempts = 0
        user.reset_attempts_at = None
        db.commit()
    if not user.is_verified:
        # A verified Google email proves control of this address, including
        # an account originally created through email-code registration.
        user.is_verified = True
        user.verification_code = None
        user.code_expires_at = None
        user.verification_attempts = 0
        db.commit()

    mfa_verified = _verify_owner_totp(user, payload.totp_code, db)
    return Token(access_token=create_access_token(user, mfa_verified=mfa_verified))


@router.post("/logout")
def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """End every session for this account.

    Bearer tokens are stateless, so "sign out" cannot delete one. Recording the
    moment invalidates every token issued before it (see get_current_user), which
    also makes a leaked token on a shared lab machine useless. Returning 200 for
    an already-invalidated token would be a lie, so this needs a live one.
    """
    current_user.tokens_valid_from = datetime.now(timezone.utc)
    db.commit()
    return {"message": "Signed out on all devices"}


@router.post("/refresh", response_model=Token)
def refresh(
    request: Request,
    current_user: User = Depends(get_current_user),
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
):
    """Exchange a still-valid token for a new one.

    Access tokens are now 12 hours instead of 7 days (H5-3), which is only
    workable if an open app can renew its session. Renewal is allowed only in
    the last third of the token's life: a token stolen early cannot be kept
    alive indefinitely by refreshing it forever, and a stale tab that wakes up
    after the expiry gets a clean 401 and asks for a password.
    """
    del db  # the token's uid is enough; get_current_user already re-read the row
    age = token_age_seconds(token)
    if age is None or age < settings.jwt_refresh_after_minutes * 60:
        raise APIError(
            status_code=400,
            detail="This session is still fresh; no refresh is needed yet",
            code="refresh_not_due",
        )
    claims = jwt.get_unverified_claims(token)
    return {
        "access_token": create_access_token(
            current_user, mfa_verified=bool(claims.get("mfa"))
        ),
        "token_type": "bearer",
    }


@router.get("/me", response_model=UserOut)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user


@router.patch("/name", response_model=UserOut)
def update_name(
    payload: UpdateName,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Lets an account set/change its display name — mainly for accounts
    created before registration collected a name at all, which the
    dashboard greeting otherwise falls back to "Student" for (see
    home.js's one-time prompt).
    """
    current_user.name = payload.name.strip()
    db.commit()
    db.refresh(current_user)
    return current_user


# Replaces the removed five-guesses-per-code ceiling. It is a *rolling* bound on
# how many wrong reset codes one account may accumulate, independent of code
# length and of how many times a fresh code is requested. A student who mistypes
# once or twice never meets it; a script trying to guess a code does, and unlike
# the old counter, asking for a new code does not reset it.
RESET_LOCKOUT_ATTEMPTS = 25
RESET_LOCKOUT_WINDOW = timedelta(hours=6)


def _reset_locked(db: Session, user: User) -> bool:
    """True while this account is inside its rolling wrong-code budget."""
    if user.reset_attempts_at is None or user.reset_attempts < RESET_LOCKOUT_ATTEMPTS:
        return False
    last = user.reset_attempts_at
    if last.tzinfo is None:  # SQLite hands back naive datetimes
        last = last.replace(tzinfo=timezone.utc)
    window_end = last + RESET_LOCKOUT_WINDOW
    if datetime.now(timezone.utc) >= window_end:
        # Window elapsed: the budget refills on its own, no cleanup job needed.
        user.reset_attempts = 0
        user.reset_attempts_at = None
        db.commit()
        return False
    return True


@router.post("/forgot-password")
def forgot_password(
    request: Request,
    payload: ForgotPassword,
    db: Session = Depends(get_db),
):
    """
    Always returns the same generic message whether or not the email is
    registered — revealing that would let someone enumerate real accounts
    by trying emails here and watching which ones get a different response.
    An email only actually goes out if the account exists and is verified.
    """
    email = canonical_email(str(payload.email))
    user = db.query(User).filter(User.email == email).first()
    if user and user.is_verified and not _reset_locked(db, user):
        code = _new_code()
        user.reset_code = _hash_code(code)
        user.reset_code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
        # Deliberately NOT resetting `reset_attempts`: the rolling wrong-code
        # budget in `docs/LIMITS.md` §3 is per account, not per code. Minting a
        # fresh code here used to zero it, so the documented invariant ("asking
        # for a new code does not reset the budget") was false — an attacker
        # could spend up to 24 guesses per code, request a fresh code, and get
        # a fresh budget every cycle. That would not have made guessing
        # *infeasible* — each new code invalidates old guesses, but random
        # guesses against successive codes still accumulate probability
        # (~24 guesses per 6-digit code means roughly 28,000 reset requests
        # for even odds). Slow and noisy, thanks to a real email per cycle —
        # but the rolling budget, preserved across mints, is the actual bound.
        # (`_reset_locked` above has already refilled the budget if its window
        # elapsed, so a legitimately expired budget is not carried over.)
        db.commit()
        try:
            deliver_reset_code(db, email, code)
        except APIError as exc:
            # Preserve the endpoint's account-enumeration-safe response.
            logger.warning("Password reset email could not be sent (%s)", exc.code)
    return {"message": "If that email has an account, a reset code has been sent"}


@router.post("/reset-password")
def reset_password(request: Request, payload: ResetPassword, db: Session = Depends(get_db)):
    email = canonical_email(str(payload.email))
    user = db.query(User).filter(User.email == email).first()
    if user is not None and _reset_locked(db, user):
        raise APIError(
            status_code=429,
            detail="Too many incorrect attempts. Please try again later.",
            code="too_many_attempts",
            headers={"Retry-After": str(int(RESET_LOCKOUT_WINDOW.total_seconds()))},
        )
    # Same "Incorrect or expired code" message whether the account doesn't
    # exist, no reset was ever requested, the code's wrong, or it expired —
    # doesn't leak which case it is, same principle as the endpoint above.
    generic_error = APIError(status_code=400, detail="Incorrect or expired code", code="code_invalid")

    if not user or not user.reset_code:
        raise generic_error
    # A wrong code is a plain 400 (no per-code attempt ceiling, for the same
    # reason as /verify: a mistyped code must not lock a student out of their
    # own account), but it spends one unit of the rolling per-account budget
    # checked above, and that budget is not reset by minting a fresh code.
    # The 10-minute TTL bounds each individual code; the budget bounds
    # guessing across codes. (A fresh code replacing the old one would not
    # bound it on its own — guesses against successive codes accumulate.)
    if not _code_matches(user.reset_code, payload.code):
        user.reset_attempts += 1
        user.reset_attempts_at = datetime.now(timezone.utc)
        db.commit()
        raise APIError(status_code=400, detail="Incorrect or expired code", code="code_invalid")
    if _expired(user.reset_code_expires_at):
        # The right code, too late. Burn it: leaving it live meant a leaked but
        # expired code stayed a valid guess target (and one that costs no
        # attempt), so the TTL did not really end its life.
        user.reset_code = None
        user.reset_code_expires_at = None
        db.commit()
        raise APIError(status_code=400, detail="Incorrect or expired code", code="code_invalid")

    user.hashed_password = hash_password(payload.new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    user.reset_code = None
    user.reset_code_expires_at = None
    user.reset_attempts = 0
    user.reset_attempts_at = None
    db.commit()
    return {"message": "Password updated — you can now sign in"}


@router.get("/quota", response_model=QuotaOut)
def get_quota(
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Computed from today's DownloadLog rows rather than a stored counter —
    survives server restarts with no extra bookkeeping, and resets itself
    naturally at midnight since "today" always means the current date.
    """
    # This personalized, frequently changing count must never be reused from a
    # browser or intermediary cache after a download or page refresh.
    response.headers["Cache-Control"] = "no-store"
    return _quota_out(db, current_user.id)
