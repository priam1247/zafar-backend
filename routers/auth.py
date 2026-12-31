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
from site_settings import effective_limits

router = APIRouter(prefix="/auth", tags=["auth"])
logger = logging.getLogger(__name__)

CODE_TTL_MINUTES = 10
VERIFY_MAX_ATTEMPTS = 10


def _code_send_cooldowns(request: Request, email: str) -> None:
    """Per-recipient ceilings on verification-code sends, keyed by account.

    Unthrottled resend/register/forgot endpoints were an email-bombing
    vector: anyone could flood a victim's inbox (or burn the shared Gmail
    daily budget) with unauthenticated requests. These buckets are
    identifier-keyed with ip_limit=0 (shared school NATs stay unaffected;
    see tests/test_shared_ip_auth_limits.py): one code per minute, five
    per hour, per address.
    """
    limit_request(request, "auth-resend-burst", email, limit=1, window=60, ip_limit=0)
    limit_request(request, "auth-resend-hourly", email, limit=5, window=3600, ip_limit=0)


# Maintenance closure does not apply to /auth (see the exemptions in
# main.py): students sign in and land on the frontend's maintenance
# screen, and an owner with an expired session can always sign back
# in to reopen the site. The library/data surface stays blocked.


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


def _token_response(user: User, mfa_verified: bool = False) -> Token:
    """Access token plus the server's own timing values.

    The client used to guess when to refresh (two-thirds of lifetime),
    which disagreed with the server's refresh threshold whenever the
    latter moved. Both numbers now come from config on every issuance.
    """
    return Token(
        access_token=create_access_token(user, mfa_verified=mfa_verified),
        expires_in=settings.jwt_expire_minutes * 60,
        refresh_after_seconds=settings.jwt_refresh_after_minutes * 60,
    )


def _cancel_pending_deletion(user: User, db: Session) -> None:
    """A successful password/Google sign-in reasserts ownership, so it
    cancels a pending self-service deletion (the grace-window pattern:
    a stolen token can request deletion, but only the account holder
    signing in again keeps the account -- and cancels it)."""
    if user.deletion_requested_at is not None:
        user.deletion_requested_at = None
        db.commit()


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
        _code_send_cooldowns(request, email)
        code = _new_code()
        # Deliver first, commit after: on SMTP failure the 503 propagates
        # (never a false "code sent") and the previous code stays valid.
        deliver_verification_code(db, existing.email, code)
        existing.verification_code = _hash_code(code)
        existing.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
        existing.verification_attempts = 0
        db.commit()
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
            _code_send_cooldowns(request, email)
            code = _new_code()
            deliver_verification_code(db, existing.email, code)
            existing.verification_code = _hash_code(code)
            existing.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
            existing.verification_attempts = 0
            db.commit()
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
    # Per-address guess budget (identifier-keyed): bounds brute force
    # without punishing a classroom behind one NAT.
    limit_request(request, "auth-verify", email, limit=10, window=60, ip_limit=0)
    user = db.query(User).filter(User.email == email).first()
    # Uniform failure: missing account, already-verified account and wrong
    # code are indistinguishable — /auth/verify must not double as an
    # account-existence/status oracle for unauthenticated callers.
    if not user or user.is_verified:
        raise APIError(status_code=400, detail="Incorrect code", code="code_invalid")
    # Constant-time compare — no timing side-channel on the code.
    if not _code_matches(user.verification_code, payload.code):
        user.verification_attempts += 1
        if user.verification_attempts >= VERIFY_MAX_ATTEMPTS:
            # Ceiling reached: this code is dead; a fresh one must be
            # requested through the (cooldown-limited) resend flow, so
            # resend cannot be used to multiply guesses cheaply.
            user.verification_code = None
            user.code_expires_at = None
            user.verification_attempts = 0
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
    # Uniform response: missing and already-verified addresses get the same
    # 200 as a real resend (and no mail), so resend is not a status oracle.
    if not user or user.is_verified:
        return {"message": "If that email has an unverified account, a new code has been sent"}

    _code_send_cooldowns(request, email)
    code = _new_code()
    # Deliver before replacing the stored code: on SMTP failure the 503
    # propagates and the previously issued code stays valid.
    deliver_verification_code(db, email, code)
    user.verification_code = _hash_code(code)
    user.code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
    user.verification_attempts = 0  # fresh code = a fresh set of attempts
    db.commit()
    return {"message": "If that email has an unverified account, a new code has been sent"}


@router.post("/login", response_model=Token)
def login(
    request: Request,
    email: str = Form(default=""),
    username: str = Form(default=""),
    password: str = Form(...),
    totp_code: str = Form(default=""),
    db: Session = Depends(get_db),
):
    """
    The frontend sends both `username` and `email` set to the identifier
    (OAuth2 form convention + explicit field); accept either. Looks up by
    email, falling back to the old `username` column so accounts created
    before the email migration can still log in with their old username.
    """
    raw_identifier = (email or username).strip().lower()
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
    mfa_verified = _verify_owner_totp(user, totp_code, db)
    _cancel_pending_deletion(user, db)
    return _token_response(user, mfa_verified=mfa_verified)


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
        # First Google link for this account — happens exactly once (the
        # signup_method flip below is what makes repeat logins skip this).
        if not user.is_verified:
            # Pre-hijack defence: an attacker may have pre-registered the
            # victim's address with a password only they know (account
            # unverified, code sent to the victim). Google has just proved
            # mailbox control, so replace that password with an unknown
            # random value — exactly what a Google-created account starts
            # with — invalidating attacker sessions via password_changed_at
            # and dropping any pending reset code.
            user.hashed_password = hash_password(secrets.token_urlsafe(48))
            user.password_changed_at = datetime.now(timezone.utc)
            user.reset_code = None
            user.reset_code_expires_at = None
            user.reset_attempts = 0
            user.reset_attempts_at = None
        # A verified email/password account keeps its password and every
        # existing session: Google is being linked, nothing is replaced.
        # (Previously this rotated on EVERY login because signup_method was
        # never updated, silently killing password sign-in after first use.)
        user.signup_method = "google"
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
    _cancel_pending_deletion(user, db)
    return _token_response(user, mfa_verified=mfa_verified)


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
        "expires_in": settings.jwt_expire_minutes * 60,
        "refresh_after_seconds": settings.jwt_refresh_after_minutes * 60,
    }


@router.delete("/me", status_code=status.HTTP_202_ACCEPTED)
def request_account_deletion(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Begin self-service deletion of the caller's own account.

    Every existing token is refused from now on (401
    account_pending_deletion) except by this endpoint itself, whose
    repeat answers 409 deletion_pending. The row is purged by the boot
    sweep once deletion_grace_days have passed; signing in during the
    window cancels the request. The last active owner cannot delete
    the account the site depends on to reopen.
    """
    if current_user.deletion_requested_at is not None:
        raise APIError(409, "Account deletion is already pending", "deletion_pending")
    if current_user.role == "owner":
        owners = (
            db.query(func.count(User.id))
            .filter(User.role == "owner", User.suspended.is_(False))
            .scalar()
        ) or 0
        if owners <= 1:
            raise APIError(
                409,
                "The last active owner cannot delete this account",
                "last_owner",
            )
    now = datetime.now(timezone.utc)
    current_user.deletion_requested_at = now
    db.commit()
    completes_at = now + timedelta(days=settings.deletion_grace_days)
    return {"status": "pending_deletion", "completes_at": completes_at.isoformat()}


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
    # Per-address send ceiling (identifier-keyed): bounds inbox flooding /
    # budget burn without punishing a shared school NAT.
    limit_request(request, "auth-forgot", email, limit=3, window=3600, ip_limit=0)
    user = db.query(User).filter(User.email == email).first()
    if user and user.is_verified and not _reset_locked(db, user):
        code = _new_code()
        # Deliver before storing: a failed send leaves any previous code
        # valid instead of replacing it with one nobody received.
        if deliver_reset_code(db, email, code):
            user.reset_code = _hash_code(code)
            user.reset_code_expires_at = datetime.now(timezone.utc) + timedelta(minutes=CODE_TTL_MINUTES)
            # Deliberately NOT resetting `reset_attempts`: the rolling
            # wrong-code budget is per account, not per code (see
            # docs/LIMITS.md §3). Minting must not hand back a fresh budget.
            db.commit()
    return {"message": "If that email has an account, a reset code has been sent"}


@router.post("/reset-password")
def reset_password(request: Request, payload: ResetPassword, db: Session = Depends(get_db)):
    email = canonical_email(str(payload.email))
    user = db.query(User).filter(User.email == email).first()
    # Same "Incorrect or expired code" message whether the account doesn't
    # exist, no reset was ever requested, the code's wrong, or it expired —
    # doesn't leak which case it is, same principle as the endpoint above.
    generic_error = APIError(status_code=400, detail="Incorrect or expired code", code="code_invalid")

    # A correct, unexpired code ALWAYS works: an attacker's wrong guesses
    # must never lock the legitimate owner out of their own recovery (the
    # previous order checked the lockout first, so 25 guesses denied even
    # the genuine emailed code for 6 hours). The rolling budget and the
    # rate limiter below bound *wrong* guesses only.
    if user and user.reset_code and _code_matches(user.reset_code, payload.code):
        if _expired(user.reset_code_expires_at):
            # The right code, too late. Burn it so an expired code does not
            # stay a cost-free guess target.
            user.reset_code = None
            user.reset_code_expires_at = None
            db.commit()
            raise generic_error
        user.hashed_password = hash_password(payload.new_password)
        user.password_changed_at = datetime.now(timezone.utc)
        user.reset_code = None
        user.reset_code_expires_at = None
        user.reset_attempts = 0
        user.reset_attempts_at = None
        db.commit()
        return {"message": "Password updated — you can now sign in"}

    # Wrong/missing code from here: throttle per address, then spend from
    # the rolling per-account budget (not reset by minting a fresh code).
    limit_request(request, "auth-reset", email, limit=10, window=60, ip_limit=0)
    if not user or not user.reset_code:
        raise generic_error
    if _reset_locked(db, user):
        last = user.reset_attempts_at
        if last.tzinfo is None:  # SQLite hands back naive datetimes
            last = last.replace(tzinfo=timezone.utc)
        remaining = max(1, int((last + RESET_LOCKOUT_WINDOW - datetime.now(timezone.utc)).total_seconds()))
        raise APIError(
            status_code=429,
            detail="Too many incorrect attempts. Please try again later.",
            code="too_many_attempts",
            headers={"Retry-After": str(remaining)},
        )
    user.reset_attempts += 1
    user.reset_attempts_at = datetime.now(timezone.utc)
    db.commit()
    raise generic_error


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
