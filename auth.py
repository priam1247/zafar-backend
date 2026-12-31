import base64
import binascii
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import Depends, Request, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from config import settings
from database import get_db
from errors import APIError
from models import User

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=10)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

# bcrypt reads only the first 72 bytes of its input. Longer passwords are not
# "more secure" — everything past byte 72 is silently ignored, so two different
# passwords sharing a 72-byte prefix authenticate identically. Reject them
# instead of accepting input whose tail does nothing.
BCRYPT_MAX_PASSWORD_BYTES = 72

# A real bcrypt hash of a value nobody knows, used to burn the same ~50ms of
# CPU when an account does not exist. Without this, /auth/login answers in
# ~0ms for an unknown email and ~55ms for a known one (measured), which turns
# the endpoint into an account-existence oracle and undoes the enumeration
# safety that /auth/forgot-password is carefully built around.
_DUMMY_PASSWORD_HASH = pwd_context.hash(secrets.token_urlsafe(32))

_credentials_error = APIError(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    code="bad_credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def verify_password_or_dummy(plain_password: str, hashed_password: str | None) -> bool:
    """Verify a password, spending the same bcrypt work when the account is missing.

    Returns False when `hashed_password` is None, but only after running the
    comparison against a throwaway hash, so the response time of "no such
    account" matches "wrong password" instead of revealing which one happened.
    """
    if hashed_password is None:
        verify_password(plain_password, _DUMMY_PASSWORD_HASH)
        return False
    return verify_password(plain_password, hashed_password)


def create_access_token(user: User, *, mfa_verified: bool = False) -> str:
    issued_at = datetime.now(timezone.utc)
    expire = issued_at + timedelta(minutes=settings.jwt_expire_minutes)
    # No name/email in the token. A bearer token ends up in devtools, crash
    # reports, proxy access logs and analytics; `sub` + `uid` are all the server
    # needs, and `/auth/me` returns the display fields to the client. The
    # `role` claim is the one exception: the frontend gate uses it only as a
    # first-paint fallback while /admin/whoami resolves (handover MUST #24).
    # Server-side authorization NEVER trusts it — every check re-reads the
    # user row — so a stale or forged claim grants nothing.
    claims = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role or "student",  # NULL row role = student
        "iat": issued_at.timestamp(),
        "exp": expire,
    }
    if mfa_verified:
        claims["mfa"] = True
    return jwt.encode(
        claims,
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )


def token_age_seconds(token: str) -> int | None:
    """Seconds since this token's `iat`, or None if it carries no usable one."""
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except JWTError:
        return None
    issued = payload.get("iat")
    if not isinstance(issued, (int, float)):
        return None
    return int(time.time() - float(issued))


def get_current_user(
    request: Request = None,
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        username = payload.get("sub")
        if username is None:
            raise _credentials_error
    except JWTError:
        raise _credentials_error

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise _credentials_error
    if user.suspended:
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is suspended",
            code="user_suspended",
        )
    if user.deletion_requested_at is not None:
        # Deletion pending (DELETE /auth/me): the account is signed out
        # everywhere except the deletion endpoint itself, whose repeat
        # call answers 409 deletion_pending instead of a misleading 401.
        # Signing in again cancels the pending deletion, after which the
        # pre-request tokens work as before (no cutoff was stamped).
        is_deletion_request = (
            request is not None
            and request.method == "DELETE"
            and request.url.path.rstrip("/") == "/auth/me"
        )
        if not is_deletion_request:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="This account is pending deletion; sign in to cancel it",
                code="account_pending_deletion",
            )
    if user.role == "owner" and (not user.admin_totp_enabled or payload.get("mfa") is not True):
        raise APIError(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Owner access requires a fresh authenticator verification",
            code="admin_mfa_required",
        )
    # A token is invalid if it predates the last password change OR the last
    # explicit sign-out, whichever happened later.
    issued_at = payload.get("iat")
    for cutoff in (user.password_changed_at, user.tokens_valid_from):
        if cutoff is None:
            continue
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=timezone.utc)
        if not isinstance(issued_at, (int, float)) or float(issued_at) < cutoff.timestamp():
            raise _credentials_error
    # Admin activity is stored at most once per minute; ordinary traffic does
    # not turn every API read into an additional database write.
    # `last_active_at` powers the admin "last seen" column, not correctness, so
    # it must not cost a database write per user per minute. On D1's free tier
    # (100k rows written/day) 100 active students would spend up to 144k writes a
    # day on activity tracking alone — before any download, search, or signup —
    # and when D1 hits that ceiling writes start failing, including quota
    # reservations. Sample instead: coarse buckets, one write per ~10 minutes.
    #
    # The bucket granularity is also what makes this cheap on Postgres/SQLite,
    # where it is simply fewer commits.
    now = datetime.now(timezone.utc)
    last_active = user.last_active_at
    if last_active is not None and last_active.tzinfo is None:
        last_active = last_active.replace(tzinfo=timezone.utc)
    if last_active is None or (now - last_active).total_seconds() >= 600:
        user.last_active_at = now
        db.commit()
    return user


# ---------------------------------------------------------------------------
# Signed download URLs (verified by the download-proxy Cloudflare Worker)
# ---------------------------------------------------------------------------

def make_claim_token(download_id: int, user_id: int, category: str) -> str:
    """Mint the token the download proxy quotes back in X-Download-Ticket.

    Bound to one ticket, one user and one expiry, and to the same signing secret
    as the download URL, so a token cannot be moved between tickets or accounts.
    """
    expires = int(time.time()) + settings.download_link_ttl_seconds
    msg = f"claim.{download_id}.{user_id}.{category}.{expires}".encode()
    sig = hmac.new(settings.download_signing_secret.encode(), msg, hashlib.sha256).digest()
    token = f"{download_id}.{user_id}.{expires}." + base64.urlsafe_b64encode(sig).decode().rstrip("=")
    # The category rides along so a claim works even if the ticket row is gone.
    return base64.urlsafe_b64encode(f"{category}|{token}".encode()).decode().rstrip("=")


def read_claim_token(token: str) -> tuple[int, int, str] | None:
    """Return (download_id, user_id, category) or None if the token is not ours."""
    try:
        padded = token + "=" * (-len(token) % 4)
        category, _, inner = base64.urlsafe_b64decode(padded.encode()).decode().partition("|")
        download_id_s, user_id_s, expires_s, sig_b64 = inner.split(".", 3)
        download_id, user_id, expires = int(download_id_s), int(user_id_s), int(expires_s)
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None
    if time.time() > expires:
        return None
    msg = f"claim.{download_id}.{user_id}.{category}.{expires}".encode()
    expected = base64.urlsafe_b64encode(
        hmac.new(settings.download_signing_secret.encode(), msg, hashlib.sha256).digest()
    ).decode().rstrip("=")
    if not secrets.compare_digest(expected, sig_b64):
        return None
    return download_id, user_id, category


def make_signed_download_url(
    file_id: str, file_name: str, ticket: str | None = None
) -> str:
    """Create a resumable signed Worker URL for a Drime library file.

    Drime is the only library source. The signed message keeps the
    `drime.` prefix the download Worker/panel verify against, and the
    URL path is `/dl/drime/{hash}`.

    Lifetime is `download_link_ttl_seconds`, which is deliberately long: the URL
    is the resume handle, so a student whose connection drops two minutes in can
    reconnect and continue from the byte they reached instead of starting over.
    """
    if not settings.download_signing_secret:
        raise APIError(status_code=500, detail="Download signing is not configured", code="download_signing_unavailable")

    if not ticket:
        # Nothing may download without a ticket: it is the only thing that can
        # spend an allowance unit, and it is covered by the signature.
        raise APIError(status_code=500, detail="A download ticket is required", code="download_signing_unavailable")

    # Drime bytes are panel-only by design. Fail loudly here rather than
    # minting a link that 404s at the wrong host.
    base = settings.drime_proxy_base_url
    if not base:
        raise APIError(
            status_code=503,
            detail="Drime downloads are not configured on this server",
            code="drime_proxy_unconfigured",
        )

    expiry = int(time.time()) + settings.download_link_ttl_seconds
    # The ticket is part of the signed message so it cannot be stripped from the
    # URL to skip the allowance claim.
    msg = f"drime.{file_id}.{expiry}.{ticket}".encode()
    sig = hmac.new(settings.download_signing_secret.encode(), msg, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    base = base.rstrip("/")
    return (
        f"{base}/dl/drime/{quote(file_id, safe='')}"
        f"?exp={expiry}&sig={sig_b64}&name={quote(file_name)}"
        f"&ticket={quote(ticket, safe='')}"
    )
