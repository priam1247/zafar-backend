import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import models  # noqa: F401 — must be imported so create_all sees the tables
from config import settings
from database import Base, SessionLocal, engine, get_db
from models import ApiErrorEvent
from routers import admin as admin_router
from routers import auth as auth_router
from routers import drive as drive_router
from routers import intake as intake_router
from site_settings import public_settings


def _run_migrations():
    """
    create_all() only creates tables that don't exist yet — it never alters
    an existing one. This app has no Alembic set up, so every hand-rolled
    schema change lives here, in one connection / one commit. Safe to run
    on every startup.
    """
    # inspect() works against SQLite, Postgres, or anything else SQLAlchemy
    # supports — unlike "PRAGMA table_info", which is SQLite-only and
    # throws a syntax error on Postgres.
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("users")}
    dl_cols = {c["name"] for c in inspector.get_columns("download_logs")}

    with engine.connect() as conn:
        if "email" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR"))
        if "password_changed_at" not in cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email ON users(email)"))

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

        if "confirmed" not in dl_cols:
            conn.execute(text(
                "ALTER TABLE download_logs ADD COLUMN confirmed BOOLEAN DEFAULT false"
            ))
            # Grandfather every pre-existing row as confirmed — there's no
            # way to know in hindsight whether an old download actually
            # completed, and treating them all as unconfirmed would let
            # every existing user's quota silently reset for free.
            conn.execute(text("UPDATE download_logs SET confirmed = true"))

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
        # Bound the operational/search history without pruning the durable
        # admin audit trail.
        conn.execute(
            text("DELETE FROM api_error_events WHERE at < :cutoff"),
            {"cutoff": datetime.now(timezone.utc) - timedelta(days=90)},
        )
        conn.execute(
            text("DELETE FROM search_log WHERE at < :cutoff"),
            {"cutoff": datetime.now(timezone.utc) - timedelta(days=180)},
        )
        conn.commit()  # one commit for everything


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
    yield


app = FastAPI(
    title="Zafar API",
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

        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                try:
                    declared = int(value)
                except (TypeError, ValueError):
                    await _BODY_TOO_LARGE(scope, receive, send)
                    return
                # A negative Content-Length is malformed, and a chunked body
                # (no Content-Length) is bounded by the stream guard below.
                if declared < 0 or declared > MAX_REQUEST_BODY_BYTES:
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
                if received > MAX_REQUEST_BODY_BYTES:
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


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if (
        request.url.path.startswith(("/auth/", "/drive/", "/admin/", "/site-config"))
        or request.url.path in {"/requests", "/reports"}
    ):
        response.headers["Cache-Control"] = "no-store"
    if request.url.path.startswith("/admin"):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    # Keep a small, real server-side error history for the admin operations
    # view. Never store response bodies, tokens, emails, or query strings.
    if response.status_code >= 500 and request.url.path.startswith(("/auth/", "/drive/", "/admin/")):
        route = request.scope.get("route")
        route_name = getattr(route, "path", request.url.path)
        try:
            with SessionLocal() as db:
                db.add(ApiErrorEvent(route=route_name, status=response.status_code))
                db.commit()
        except Exception:
            logging.getLogger(__name__).exception("Could not record API error event")
    return response


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException):
    headers = dict(exc.headers or {})
    code = getattr(exc, "code", None)
    if code:
        headers.setdefault("X-Error-Code", code)
    if exc.status_code == 429:
        headers.setdefault("Retry-After", "60")
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=headers)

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
