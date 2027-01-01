from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship

from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    # Internal-only, unique per user. Never shown to or entered by the user
    # (see routers/auth.py _generate_username) — kept so the original
    # NOT NULL/unique column doesn't require a schema change.
    username = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=True)  # display name, e.g. dashboard greeting
    email = Column(String, unique=True, index=True, nullable=True)
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    password_changed_at = Column(DateTime(timezone=True), nullable=True)
    # Set by POST /auth/logout. Any token issued before this instant is rejected,
    # which is the only way to end a session with a stateless bearer token: a
    # leaked 7-day token on a shared lab machine was otherwise usable for a week.
    tokens_valid_from = Column(DateTime(timezone=True), nullable=True)
    role = Column(String, nullable=True, index=True)  # owner, editor, viewer; NULL = student
    suspended = Column(Boolean, default=False, nullable=False)
    signup_method = Column(String, default="email", nullable=False)
    last_active_at = Column(DateTime(timezone=True), nullable=True)
    admin_totp_secret = Column(String, nullable=True)  # Fernet-encrypted; never returned by API
    admin_totp_enabled = Column(Boolean, default=False, nullable=False)
    admin_totp_last_step = Column(Integer, default=0, nullable=False)

    is_verified = Column(Boolean, default=False, nullable=False)
    verification_code = Column(String, nullable=True)
    code_expires_at = Column(DateTime(timezone=True), nullable=True)
    # Wrong-guess counter for /auth/verify. At VERIFY_MAX_ATTEMPTS the
    # pending code is invalidated (routers/auth.py verify()) and a fresh
    # code must be requested via the cooldown-limited resend.
    verification_attempts = Column(Integer, default=0, nullable=False)

    # Separate from verification_code/is_verified on purpose — resetting a
    # forgotten password must never touch (or be blocked by) the email
    # verification state of an already-verified account.
    reset_code = Column(String, nullable=True)
    reset_code_expires_at = Column(DateTime(timezone=True), nullable=True)
    reset_attempts = Column(Integer, default=0, nullable=False)
    # When reset_attempts was last raised. The lockout that replaces the old
    # five-guesses-per-code ceiling is counted over a rolling window and is
    # independent of how many digits a code has, so it neither fails a student
    # who mistypes once nor becomes weaker if the code length ever changes.
    reset_attempts_at = Column(DateTime(timezone=True), nullable=True)
    # Set when the account owner requests deletion (DELETE /auth/me).
    # Non-null = deletion pending: sessions are revoked immediately, a
    # password/Google sign-in cancels it, and the boot purge removes the
    # row (and its download history) once the grace window has passed.
    deletion_requested_at = Column(DateTime(timezone=True), nullable=True)

    # lazy="noload": downloads are never accessed via this relationship in
    # request code (quota uses a COUNT query) — don't let the ORM
    # lazy-load a user's whole download history into RAM by accident.
    downloads = relationship("DownloadLog", back_populates="user", lazy="noload")


class DownloadLog(Base):
    """
    One row per successful download. Daily quota is computed by counting
    a user's rows since midnight, rather than keeping a separate counter —
    this survives server restarts (KataBump renewals) with zero extra work,
    and doubles as an audit trail / "downloads per paper" analytics later.
    """
    __tablename__ = "download_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    file_id = Column(String, nullable=False)       # Google Drive file ID
    file_name = Column(String, nullable=False)
    category = Column(String, nullable=False)      # quota bucket: paper, book, notes, or marking_keys
    downloaded_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    # False until the client confirms the bytes actually arrived (see
    # POST /drive/confirm). Quota counting treats an unconfirmed row as
    # "still possibly in flight" only until the signed link's TTL passes —
    # after that it silently stops counting, so a failed/abandoned
    # download doesn't permanently burn the user's daily allowance.
    confirmed = Column(Boolean, default=False, nullable=False)
    # True when a claim attempt was refused because the daily allowance
    # was already spent (429 limit_reached). Kept distinct from a merely
    # unclaimed ticket so the admin overview doesn't report quota
    # refusals as failed downloads.
    quota_refused = Column(Boolean, default=False, nullable=False)

    user = relationship("User", back_populates="downloads")

    # The quota query (WHERE user_id = ? AND downloaded_at >= midnight)
    # stays index-backed forever instead of degrading into a table scan.
    __table_args__ = (
        Index("ix_downloads_user_time", "user_id", "downloaded_at"),
    )


class EmailSendCounter(Base):
    """Durable per-UTC-day global Gmail send-attempt count."""
    __tablename__ = "email_send_counters"

    day = Column(String, primary_key=True)
    count = Column(Integer, nullable=False, default=0)


class AdminAuditLog(Base):
    __tablename__ = "admin_audit_log"

    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    actor_user_id = Column(Integer, nullable=False, index=True)
    actor_email = Column(String, nullable=False)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=False)
    detail = Column(String, nullable=True)


class AdminRequest(Base):
    __tablename__ = "admin_requests"

    id = Column(Integer, primary_key=True)
    email = Column(String, nullable=True)
    section = Column(String, nullable=True)
    title = Column(String, nullable=False)
    note = Column(String, nullable=True)
    status = Column(String, nullable=False, default="open", index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class AdminReport(Base):
    __tablename__ = "admin_reports"

    id = Column(Integer, primary_key=True)
    email = Column(String, nullable=True)
    file_id = Column(String, nullable=True)
    file_name = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    note = Column(String, nullable=True)
    status = Column(String, nullable=False, default="open", index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class AdminSiteSettings(Base):
    __tablename__ = "admin_site_settings"

    id = Column(Integer, primary_key=True)  # singleton id=1
    announcement = Column(String, nullable=False, default="")
    maintenance = Column(Boolean, nullable=False, default=False)
    featured_json = Column(String, nullable=False, default="[]")
    limits_json = Column(String, nullable=False, default="{}")
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_by = Column(Integer, nullable=True)


class SearchLog(Base):
    __tablename__ = "search_log"

    id = Column(Integer, primary_key=True)
    q = Column(String, nullable=False)
    results = Column(Integer, nullable=False)
    section = Column(String, nullable=False)
    # Repeat sightings of the same query are collapsed into one row with a
    # counter instead of inserted again, so a per-keystroke search box cannot
    # burn the D1 write budget. NULL means a legacy row (counted as 1).
    count = Column(Integer, nullable=True)
    at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)


class ApiErrorEvent(Base):
    __tablename__ = "api_error_events"

    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    route = Column(String, nullable=False, index=True)
    status = Column(Integer, nullable=False)


class BroadcastImage(Base):
    """Owner-uploaded announcement image.

    Bytes are stored base64-encoded so SQLite and Cloudflare D1 handle the
    column identically. Served only to owners (preview in the owner page);
    broadcast mail embeds the decoded bytes directly, so no public URL is
    ever needed.
    """

    __tablename__ = "broadcast_images"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    content_type = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    data_b64 = Column(Text, nullable=False)
    uploaded_by = Column(Integer, nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class BroadcastIdempotencyKey(Base):
    """One row per Idempotency-Key a broadcast was sent under.

    Retrying a broadcast with the same key (and the same payload hash)
    returns the stored counts instead of emailing everyone a second
    time; the same key with a different payload is a 409. Rows are
    pruned after a week at boot (see main._prune_history).
    """

    __tablename__ = "broadcast_idempotency_keys"
    __table_args__ = (
        UniqueConstraint("actor_user_id", "key", name="uq_broadcast_idem_actor_key"),
    )

    id = Column(Integer, primary_key=True, index=True)
    actor_user_id = Column(Integer, nullable=False, index=True)
    key = Column(String(128), nullable=False)
    payload_hash = Column(String(64), nullable=False)
    result_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
