import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from jose import JWTError, jwt
from sqlalchemy import inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import database
import models  # noqa: F401 — must be imported so create_all sees the tables

from config import settings
from database import Base, SessionLocal, engine, get_db
from email_identity import canonical_email
from models import ApiErrorEvent, User
from routers import admin as admin_router
from routers import auth as auth_router
from routers import drive as drive_router
from routers import intake as intake_router
from site_settings import maintenance_closed_cached, public_settings

logger = logging.getLogger(__name__)


# Bump this whenever a step is added below. Reusing a version string that an
# earlier release already wrote makes the marker claim work is done that never
# ran, and the schema silently ends up a mix of two releases.
MIGRATION_VERSION = "2026-12-31.1"


def _run_migrations():
    """
    create_all() only creates tables that don't exist yet — it never alters
    an existing one. This app has no Alembic set up, so every hand-rolled
    schema change lives here, in one connection / one commit.

    This runs on every boot, and on D1 every statement is a billed HTTPS round
    trip against a 100k-rows-written/day budget. The ~20 DDL/DML statements below
    used to fire on every deploy even when the schema was already current, and
    the two history DELETEs re-scanned whole tables to remove nothing. A
    one-row marker in `schema_meta` records that a version's steps have run, so
    a second boot in the same release is a marker read, the column reflection
    behind the required-column guard, and the two retention DELETEs.
    """
    # inspect() works against SQLite, Postgres, or anything else SQLAlchemy
    # supports — unlike "PRAGMA table_info", which is SQLite-only and
    # throws a syntax error on Postgres.
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("users")}
    dl_cols = {c["name"] for c in inspector.get_columns("download_logs")}
    search_cols = {c["name"] for c in inspector.get_columns("search_log")}
    table_names = set(inspector.get_table_names())

    # Which columns this release absolutely requires to exist. The version
    # marker is only a fast path for "nothing to do"; it can never be the reason
    # a required column is missing. That distinction is not academic: a release
    # once added `reset_attempts_at` to the steps below while reusing the version
    # string an earlier release had already written, so the marker said "applied"
    # and the column was never created. Every request that touched the column then
    # 503'd, and the schema was a mix of two releases.
    # Every column a step below can add, across every table the steps touch.
    # Guarding only reset_attempts_at (the column behind the original mishap)
    # would still let a stale marker skip, say, users.signup_method or
    # search_log.count on a database migrated by a release that reused this
    # version string before those steps existed.
    required_columns = {
        "users": {
            "email", "password_changed_at", "tokens_valid_from", "is_verified",
            "verification_code", "code_expires_at", "name", "verification_attempts",
            "reset_code", "reset_code_expires_at", "reset_attempts", "reset_attempts_at",
            "role", "suspended", "signup_method", "last_active_at",
            "admin_totp_secret", "admin_totp_enabled", "admin_totp_last_step",
            "deletion_requested_at",
        },
        "download_logs": {"confirmed", "quota_refused"},
        "search_log": {"count"},
    }
    present_columns = {"users": cols, "download_logs": dl_cols, "search_log": search_cols}
    missing_required = {
        f"{table}.{column}"
        for table, required in required_columns.items()
        for column in required - present_columns[table]
    }

    if "schema_meta" in table_names:
        if not missing_required and _schema_is_current(engine):
            logger.info("Schema already at %s; skipping migrations", MIGRATION_VERSION)
            _prune_history(engine)
            _purge_pending_deletions(engine)
            return
        if missing_required:
            logger.warning(
                "Schema is missing %s despite reporting %s; running the migration steps",
                ", ".join(sorted(missing_required)),
                MIGRATION_VERSION,
            )
    else:
        with engine.connect() as conn:
            conn.execute(text(
                "CREATE TABLE IF NOT EXISTS schema_meta "
                "(version VARCHAR PRIMARY KEY, applied_at TIMESTAMP)"
            ))
            conn.commit()

    with engine.connect() as conn:
        if "email" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR"))
        if "password_changed_at" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users(email)"))

        if "tokens_valid_from" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN tokens_valid_from TIMESTAMP"))
        if "is_verified" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN is_verified BOOLEAN DEFAULT false"))
            conn.execute(text("UPDATE users SET is_verified = true"))  # grandfather old users
        if "verification_code" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN verification_code VARCHAR"))
        if "code_expires_at" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN code_expires_at TIMESTAMP"))
        if "name" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN name VARCHAR"))
        if "verification_attempts" not in cols:
            conn.execute(text(
                "ALTER TABLE users ADD COLUMN verification_attempts INTEGER DEFAULT 0"
            ))
            conn.execute(text("UPDATE users SET verification_attempts = 0"))
        if "reset_code" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN reset_code VARCHAR"))
        if "reset_code_expires_at" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN reset_code_expires_at TIMESTAMP"))
        if "reset_attempts" not in cols:
            conn.execute(text(
                "ALTER TABLE users ADD COLUMN reset_attempts INTEGER DEFAULT 0"
            ))
            conn.execute(text("UPDATE users SET reset_attempts = 0"))
        if "reset_attempts_at" not in cols:
            # Timestamp for the rolling lockout window that replaced the old
            # five-guesses-per-code ceiling.
            conn.execute(text("ALTER TABLE users ADD COLUMN reset_attempts_at TIMESTAMP"))
        if "deletion_requested_at" not in cols:
            # Self-service deletion (DELETE /auth/me): pending until the
            # grace window passes, then purged by _purge_pending_deletions.
            conn.execute(text("ALTER TABLE users ADD COLUMN deletion_requested_at TIMESTAMP"))

        if "quota_refused" not in dl_cols:
            conn.execute(text(
                "ALTER TABLE download_logs ADD COLUMN quota_refused BOOLEAN DEFAULT false"
            ))
        if "confirmed" not in dl_cols:
            conn.execute(text(
                "ALTER TABLE download_logs ADD COLUMN confirmed BOOLEAN DEFAULT false"
            ))
            # Grandfather every pre-existing row as confirmed — there's no
            # way to know in hindsight whether an old download actually
            # completed, and treating them all as unconfirmed would let
            # every existing user's quota silently reset for free.
            conn.execute(text("UPDATE download_logs SET confirmed = true"))

        # Search repeats are collapsed into a counter instead of re-inserted.
        # Legacy rows get NULL and are counted as 1.
        if search_cols and "count" not in search_cols:
            conn.execute(text("ALTER TABLE search_log ADD COLUMN count INTEGER"))

        # Admin additions are nullable/disabled by default. Existing accounts
        # stay ordinary students until an owner is explicitly bootstrapped.
        admin_columns = {
            "role": "VARCHAR",
            "suspended": "BOOLEAN DEFAULT false",
            "signup_method": "VARCHAR DEFAULT 'email'",
            "last_active_at": "TIMESTAMP",
            "admin_totp_secret": "VARCHAR",
            "admin_totp_enabled": "BOOLEAN DEFAULT false",
            "admin_totp_last_step": "INTEGER DEFAULT 0",
        }
        for column, definition in admin_columns.items():
            if column not in cols:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {column} {definition}"))
        if "suspended" not in cols:
            conn.execute(text("UPDATE users SET suspended = false"))
        if "signup_method" not in cols:
            conn.execute(text("UPDATE users SET signup_method = 'email'"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_users_role ON users(role)"))

        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_downloads_user_time "
            "ON download_logs(user_id, downloaded_at)"
        ))
        # History retention is NOT part of the gated steps any more: it runs
        # on every boot via _prune_history below, so a database whose schema
        # is already current still gets its 90/180-day pruning.
        # Collapse Gmail aliases onto the canonical identity. Without this, the
        # accounts already created with dots or +tags keep their independent
        # daily quotas, so fixing registration alone would not close the bypass.
        _canonicalise_existing_gmail_rows(conn)
        conn.execute(
            text("DELETE FROM schema_meta WHERE version <> :version"),
            {"version": MIGRATION_VERSION},
        )
        # Upsert, not INSERT. The DELETE above only guarantees this row is absent
        # when the stored marker was a *different* version; on the recovery path —
        # the marker already names this version but a required column is missing —
        # a plain INSERT violates the primary key and takes the whole app down at
        # startup. That path was unreachable before, so the bug had never shown.
        conn.execute(
            text(
                "INSERT INTO schema_meta (version, applied_at) VALUES (:version, :at) "
                "ON CONFLICT(version) DO UPDATE SET applied_at = :at"
            ),
            {"version": MIGRATION_VERSION, "at": datetime.now(timezone.utc)},
        )
        conn.commit()  # one commit for everything
    _prune_history(engine)
    _purge_pending_deletions(engine)


def _prune_history(engine) -> None:
    """Bound the operational/search history without pruning the durable
    admin audit trail.

    Runs on every boot, including the schema-current fast path: retention
    used to live inside the migration steps, so a database that needed no
    migration also got no pruning, ever.
    """
    with engine.connect() as conn:
        conn.execute(
            text("DELETE FROM api_error_events WHERE at < :cutoff"),
            {"cutoff": datetime.now(timezone.utc) - timedelta(days=90)},
        )
        conn.execute(
            text("DELETE FROM search_log WHERE at < :cutoff"),
            {"cutoff": datetime.now(timezone.utc) - timedelta(days=180)},
        )
        if inspect(engine).has_table("broadcast_idempotency_keys"):
            conn.execute(
                text("DELETE FROM broadcast_idempotency_keys WHERE created_at < :cutoff"),
                {"cutoff": datetime.now(timezone.utc) - timedelta(days=7)},
            )
        conn.commit()


def _purge_pending_deletions(engine) -> None:
    """Remove accounts whose deletion grace window has expired.

    Runs at boot next to history pruning. Download history goes with the
    account; admin audit rows are anonymised (actor id zeroed, email
    blanked) rather than deleted -- the audit trail of *actions* stays,
    the person behind actor rows does not. Signing in during the grace
    window cancels the request, so anything still pending here at purge
    time is genuinely abandoned.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.deletion_grace_days)
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT id FROM users WHERE deletion_requested_at IS NOT NULL "
                "AND deletion_requested_at <= :cutoff"
            ),
            {"cutoff": cutoff},
        ).all()
        for (user_id,) in rows:
            conn.execute(
                text("DELETE FROM download_logs WHERE user_id = :uid"), {"uid": user_id}
            )
            conn.execute(
                text(
                    "UPDATE admin_audit_log SET actor_user_id = 0, actor_email = '' "
                    "WHERE actor_user_id = :uid"
                ),
                {"uid": user_id},
            )
            conn.execute(
                text(
                    "DELETE FROM users WHERE id = :uid "
                    "AND deletion_requested_at IS NOT NULL "
                    "AND deletion_requested_at <= :cutoff"
                ),
                {"uid": user_id, "cutoff": cutoff},
            )
        conn.commit()
    if rows:
        logger.warning(
            "Purged %d account(s) whose deletion grace window had expired (ids %s)",
            len(rows), [row[0] for row in rows],
        )


def _schema_is_current(engine) -> bool:
    try:
        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT version FROM schema_meta ORDER BY applied_at DESC LIMIT 1")
            ).first()
        return bool(row) and row[0] == MIGRATION_VERSION
    except Exception:  # noqa: BLE001 — a missing/unreadable marker just means "run them"
        return False


def _canonicalise_existing_gmail_rows(conn) -> None:
    """Rewrite legacy Gmail aliases to their canonical form, merging duplicates.

    A duplicate is only merged when its canonical owner exists and is verified;
    anything else keeps its row (with the canonical email when free) so no
    account is ever silently deleted. Where rows do merge, the possibly-unused
    quota slots of the alias are folded into the survivor by re-pointing its
    download_logs, which is both the audit trail and the quota record.
    """
    rows = conn.execute(text("SELECT id, email, is_verified FROM users WHERE email IS NOT NULL")).all()
    by_canonical: dict[str, list[tuple[int, str, bool]]] = {}
    for user_id, email, verified in rows:
        by_canonical.setdefault(canonical_email(email), []).append(
            (user_id, email, bool(verified))
        )

    renames = 0
    merged: list[tuple[str, int, list[int]]] = []
    for canonical, group in by_canonical.items():
        if len(group) == 1:
            user_id, email, _verified = group[0]
            if email != canonical:
                conn.execute(
                    text("UPDATE users SET email = :new WHERE id = :id"),
                    {"new": canonical, "id": user_id},
                )
                renames += 1
            continue

        # Several rows for one inbox. Only a verified account may absorb the
        # others. The earlier version kept the oldest row and deleted the
        # rest regardless of verification, which could destroy the one
        # account its owner can still sign in to (an unverified row holding
        # the canonical spelling beat a verified alias by age alone) — the
        # opposite of the promise in the docstring above.
        verified = [row for row in group if row[2]]
        if not verified:
            logger.warning(
                "Gmail canonicalisation left %d unverified duplicate account(s) "
                "for %s untouched: no verified account to merge into (ids %s)",
                len(group), canonical, [row[0] for row in group],
            )
            continue
        # The canonical spelling's own row wins when it is verified; otherwise
        # the oldest verified account absorbs the unverified duplicates.
        verified.sort(key=lambda row: (row[1] != canonical, row[0]))
        survivor_id = verified[0][0]
        removed = []
        for user_id, _email, is_verified in group:
            if user_id == survivor_id or is_verified:
                # A verified duplicate keeps its row (and alias spelling) for
                # an admin to merge deliberately; a startup migration must
                # never delete a sign-in-able account on its own authority.
                continue
            conn.execute(
                text("UPDATE download_logs SET user_id = :keep WHERE user_id = :merge"),
                {"keep": survivor_id, "merge": user_id},
            )
            conn.execute(text("DELETE FROM users WHERE id = :id"), {"id": user_id})
            removed.append(user_id)
        conn.execute(
            text("UPDATE users SET email = :new WHERE id = :id"),
            {"new": canonical, "id": survivor_id},
        )
        if removed:
            merged.append((canonical, survivor_id, removed))

    # This step DELETES rows, so it has to say so. An operator reading the deploy
    # log can see exactly which accounts were folded together and into what.
    if renames:
        logger.warning(
            "Gmail canonicalisation rewrote %s email address(es) to their canonical form", renames
        )
    for canonical, survivor_id, removed in merged:
        logger.warning(
            "Gmail canonicalisation merged %s duplicate account(s) %s into id %s (%s); "
            "their download_logs were re-pointed to the survivor",
            len(removed), removed, survivor_id, canonical,
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Moved out of module scope: importing main.py (e.g. in tests, or if
    # anything else ever imports this module) no longer pays for a DB
    # connection + schema inspection + ALTERs as a side effect. It now
    # runs exactly once, right before the app starts accepting traffic —
    # same cold-start cost either way, but it no longer blocks module
    # import itself or runs a second time under a test client.
    Base.metadata.create_all(bind=engine)
    _run_migrations()
    # Name every Drime account slot at boot, configured or not. A missing
    # second key otherwise fails silently: the account simply never joins
    # the library, and its whole shelf vanishes from the website with no
    # error anywhere. Local import keeps the module import graph unchanged
    # for tests that import main without serving.
    import drime_service

    for account in drime_service._all_account_slots():
        if account["api_key"]:
            logger.info(
                "Drime account %s (%s) configured", account["id"], account["label"]
            )
        else:
            logger.warning(
                "Drime account %s (%s) is NOT configured (no API key set); "
                "its shelf will be missing from the library",
                account["id"], account["label"],
            )
    yield


app = FastAPI(
    title="Study Malawi API",
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.api_docs_enabled else None,
    redoc_url="/redoc" if settings.api_docs_enabled else None,
    openapi_url="/openapi.json" if settings.api_docs_enabled else None,
)

# Paper/book list JSON compresses ~85% — a real win on slow mobile connections.
app.add_middleware(GZipMiddleware, minimum_size=1024)

# Cap request bodies before anything parses them. Every endpoint here takes a
# small JSON or form body (the rewritten frontend sends a few hundred bytes), so
# 64 KB is far above legitimate use. Without this, an unauthenticated request
# could hand an arbitrarily large multipart or JSON body to the parser — the
# multipart parser in the previously pinned python-multipart had several
# unbounded-allocation advisories, and limit_concurrency=50 bounds concurrency
# but not per-request memory.
MAX_REQUEST_BODY_BYTES = 64 * 1024
# The owner-only announcement-image upload (routers/admin.py) is the one
# route that legitimately carries file bytes: 1 MB image (enforced in the
# endpoint, after auth) plus multipart framing.
MAX_IMAGE_UPLOAD_BODY_BYTES = 1_100_000
# 413 sits outside the app's 4xx conventions but is the correct status for this,
# and the frontend shows a generic "something went wrong" for unknown codes.
_BODY_TOO_LARGE = JSONResponse(
    status_code=413,
    content={"detail": "Request body is too large"},
    headers={"X-Error-Code": "body_too_large", "Cache-Control": "no-store"},
)


class RequestSizeLimitMiddleware:
    """Reject oversized bodies before they are read into memory."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = MAX_REQUEST_BODY_BYTES
        if (
            scope.get("method") == "POST"
            and scope.get("path") == "/admin/broadcast-image"
        ):
            limit = MAX_IMAGE_UPLOAD_BODY_BYTES

        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                try:
                    declared = int(value)
                except (TypeError, ValueError):
                    await _BODY_TOO_LARGE(scope, receive, send)
                    return
                # A negative Content-Length is malformed, and a chunked body
                # (no Content-Length) is bounded by the stream guard below.
                if declared < 0 or declared > limit:
                    await _BODY_TOO_LARGE(scope, receive, send)
                    return
                break

        received = 0
        response_started = False

        async def guarded_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge
            return message

        async def guarded_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except _BodyTooLarge:
            # Only send our own response if the app has not started one; if it
            # has, the connection is already committed and must be dropped.
            if not response_started:
                await _BODY_TOO_LARGE(scope, receive, send)


class _BodyTooLarge(Exception):
    """Internal signal that a streamed body crossed MAX_REQUEST_BODY_BYTES."""


app.add_middleware(RequestSizeLimitMiddleware)

# CORSMiddleware is registered much further down, AFTER maintenance_mode.
# Starlette executes the last-registered middleware outermost, and CORS must
# be outermost: maintenance_mode short-circuits its 503 without calling the
# next handler, so if CORS sat inside it the refusal would carry no
# Access-Control-Allow-Origin. Browsers then discard the response entirely
# and fetch() rejects with a network error — a site closed for maintenance
# presents as "could not reach the server" even though the server answered.
# (Live incident 2026-12-30: Koyeb healthy, /site-config maintenance=true,
# login showing a connection error.)


_API_PREFIXES = (
    "/auth/", "/drive/", "/admin/", "/requests", "/reports", "/site-config", "/health",
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    no_store = (
        request.url.path.startswith(("/auth/", "/admin/", "/site-config"))
        or request.url.path in {"/requests", "/reports"}
        # Thumbnail responses carry their own private caching; the global
        # no-store for /drive/ must not defeat that ETag/max-age contract.
        or (
            request.url.path.startswith("/drive/")
            and not request.url.path.startswith("/drive/thumbnail/")
        )
    )
    if no_store:
        response.headers["Cache-Control"] = "no-store"
    if request.url.path.startswith("/admin"):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    # Keep a small, real server-side error history for the admin operations
    # view. Never store response bodies, tokens, emails, or query strings.
    #
    # Every API route is covered. Prefix-matching only /auth, /drive and /admin
    # silently dropped 5xx from /requests and /reports, which are exactly the
    # student-facing endpoints an outage shows up in first.
    if response.status_code >= 500 and request.url.path.startswith(_API_PREFIXES):
        route = request.scope.get("route")
        route_name = getattr(route, "path", request.url.path)
        try:
            with SessionLocal() as db:
                db.add(ApiErrorEvent(route=route_name, status=response.status_code))
                db.commit()
        except Exception:
            logging.getLogger(__name__).exception("Could not record API error event")
    return response


# --- maintenance mode ------------------------------------------------------
# The admin flag and the frontend's maintenance screen existed long before
# enforcement did, so for a while "maintenance" was a banner students could
# walk straight past with a direct API call. Enforced here, in the app, so
# it covers every endpoint at once and cannot be forgotten in a new router.
# The refusal contract (503 + X-Error-Code: maintenance + Retry-After)
# follows the reconciled frontend handover (zafar-frontend PR #91, §3/§6):
# the code is deliberately "maintenance" on both sides — the frontend
# reads X-Error-Code generically and never branches on the string. (PR #116
# briefly renamed it to maintenance_mode from the pre-reconciliation doc;
# #91 had already adjudicated against that, so it was reverted unchanged.)
#
# Exemptions, by design -- the frontend gate is a UX layer over the same
# contract, not the boundary itself:
# - health probes, the public /site-config the gate polls, API docs, and
#   /admin/whoami: the gate's owner signal must answer for editor/viewer
#   too (their handlers still enforce roles). CORS preflights are handled
#   by the method check in the middleware.
# - ALL of /auth/: sign-in, register, verify, refresh and password reset
#   stay live while closed. Students sign in and land on the frontend's
#   maintenance screen; an owner with an expired session can sign back in
#   (TOTP included) and reopen the site.
# /admin is deliberately NOT exempt: only the owner bypasses (via
# _is_owner below, DB role only), so editors and viewers are refused like
# students — settings included. The owner keeps the off-switch here.
# Everything else -- the library, downloads, requests, reports -- refuses
# non-owners with a maintenance 503 while the flag is on. The flag itself
# is cached in site_settings (5s TTL, busted in-request by settings PATCH).
_MAINTENANCE_EXEMPT_PREFIXES = ("/auth/",)
_MAINTENANCE_EXEMPT_PATHS = {
    "/health", "/health/db", "/site-config", "/docs", "/openapi.json", "/redoc",
    "/admin/whoami",
}


def _is_owner(request: Request) -> bool:
    """True only for a real owner. A malformed or expired token means no."""
    scheme, _, token = (request.headers.get("authorization") or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return False
    try:
        payload = jwt.decode(
            token.strip(), settings.jwt_secret_key, algorithms=[settings.jwt_algorithm]
        )
    except JWTError:
        return False
    if payload.get("sub") is None:
        return False
    try:
        with database.SessionLocal() as db:
            user = db.query(User).filter(User.username == payload.get("sub")).first()
            return user is not None and user.role == "owner" and not user.suspended
    except Exception:  # noqa: BLE001
        # Fail closed (the owner gets the maintenance refusal), but never
        # silently: a DB that cannot answer the owner check during
        # maintenance is an incident an operator must see in the log.
        logging.getLogger(__name__).exception(
            "Owner check failed; treating the caller as a non-owner"
        )
        return False


@app.middleware("http")
async def maintenance_mode(request: Request, call_next):
    path = request.url.path
    if (
        request.method != "OPTIONS"
        and path not in _MAINTENANCE_EXEMPT_PATHS
        and not path.startswith(_MAINTENANCE_EXEMPT_PREFIXES)
        and maintenance_closed_cached()
        and not _is_owner(request)
    ):
        # 503 with Retry-After: the honest answer for "temporarily closed", and
        # the one that keeps search engines and uptime pingers from deciding the
        # site is gone for good. The security headers are repeated here because
        # short-circuiting skips security_headers (this middleware wraps it);
        # CORS headers are added by CORSMiddleware outside this one.
        # Recorded like any other 5xx, but labelled with the code so the
        # operations view can tell a maintenance wave from an outage.
        try:
            with SessionLocal() as db:
                db.add(ApiErrorEvent(route=f"{path} [maintenance]"[:160], status=503))
                db.commit()
        except Exception:  # noqa: BLE001 - recording must never mask the refusal
            logging.getLogger(__name__).exception("Could not record maintenance refusal")
        return JSONResponse(
            status_code=503,
            content={
                "detail": "The library is temporarily closed for maintenance. Please try again shortly.",
                "maintenance": True,
            },
            headers={
                "Retry-After": "300",
                "X-Error-Code": "maintenance",
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            },
        )
    return await call_next(request)


# Outermost on purpose — see the note where RequestSizeLimitMiddleware is
# registered. Registered last, so Starlette wraps every middleware above
# (maintenance, security headers, size limit) in CORS: their responses,
# including short-circuited ones like the maintenance 503, still leave with
# Access-Control-Allow-Origin and the exposed X-Error-Code/Retry-After
# headers a browser needs to let JS read them.
#
# Browser origins are deployment configuration; the canonical production
# origin is https://studymw.netlibrary.dpdns.org. Bearer tokens do not use cookies.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Error-Code", "X-Attempts-Remaining", "Retry-After", "X-Total-Count"],
)


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException):
    headers = dict(exc.headers or {})
    code = getattr(exc, "code", None)
    if code:
        headers.setdefault("X-Error-Code", code)
    if exc.status_code == 429:
        headers.setdefault("Retry-After", "60")
    content: dict = {"detail": exc.detail}
    if code == "maintenance":
        # Same body shape the maintenance middleware sends, so clients see
        # one closure contract wherever a refusal is raised.
        content["maintenance"] = True
    return JSONResponse(status_code=exc.status_code, content=content, headers=headers)

app.include_router(auth_router.router)
app.include_router(drive_router.router)
app.include_router(admin_router.router)
app.include_router(intake_router.router)


@app.exception_handler(OperationalError)
async def db_unreachable_handler(request: Request, exc: OperationalError):
    # Without this, a dead DB connection crashes the whole ASGI app with a
    # raw traceback (see the "connection timed out" incident) instead of
    # a normal HTTP response — the frontend just hangs on "Please wait...".
    # This turns that into a clean, expected error the client can show.
    return JSONResponse(
        status_code=503,
        content={"detail": "Database temporarily unreachable — please try again shortly"},
        headers={"X-Error-Code": "db_unreachable", "Cache-Control": "no-store"},
    )


@app.get("/site-config")
def site_config(db: Session = Depends(get_db)):
    """Public display settings only; no admin/account data is exposed."""
    return public_settings(db)


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    return {"status": "ok"}


@app.api_route("/health/db", methods=["GET", "HEAD"])
def health_db(db: Session = Depends(get_db)):
    """
    Separate from /health on purpose — this one actually touches the
    database, so it's useful for checking that the DB is reachable. A dead
    DB here returns the clean 503 from db_unreachable_handler above instead
    of just quietly failing. Don't point an uptime pinger at it on Neon
    (it keeps the compute awake and burns CU-hours); on D1 it's harmless.
    """
    db.execute(text("SELECT 1"))
    return {"status": "ok", "db": "reachable"}
