import os
import sys

import pytest

# Must be set before `config` (and anything importing it) loads, since
# pydantic-settings reads the environment at import time.
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-do-not-use-in-prod")
os.environ.setdefault("DRIVE_ROOT_FOLDER_ID", "root-folder-id")
os.environ.setdefault("GOOGLE_SERVICE_ACCOUNT_JSON", "{}")
os.environ.setdefault("DOWNLOAD_PROXY_BASE_URL", "https://downloads.example.test")
os.environ.setdefault("DOWNLOAD_SIGNING_SECRET", "test-download-signing-secret")
os.environ.setdefault("SMTP_USER", "test@gmail.com")
os.environ.setdefault("SMTP_PASS", "test-smtp-password")
os.environ.setdefault("DAILY_PAPER_LIMIT", "3")
os.environ.setdefault("DAILY_BOOK_LIMIT", "2")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import database  # noqa: E402


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def db_session(monkeypatch):
    """
    Fresh in-memory SQLite per test, wired into database.SessionLocal so
    every app module (which imported get_db already) uses it.
    """
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", TestingSessionLocal)

    import models  # noqa: F401 — registers tables on Base.metadata
    database.Base.metadata.create_all(bind=engine)

    yield TestingSessionLocal
    database.Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session, monkeypatch):
    import main  # imported here so it binds to the patched engine/session
    import email_utils
    from database import get_db

    monkeypatch.setattr(email_utils, "send_code", lambda email, code: None)
    monkeypatch.setattr(email_utils, "send_reset_code", lambda email, code: None)

    def _override_get_db():
        db = db_session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = _override_get_db
    from rate_limit import _buckets, _lock
    with _lock:
        _buckets.clear()
    with TestClient(main.app) as c:
        yield c
    main.app.dependency_overrides.clear()


@pytest.fixture()
def fake_drive_tree(monkeypatch):
    """
    Stands in for drive_service.list_files_recursive so tests never hit
    the real Google Drive API / need real service-account credentials.
    """
    import drive_service
    import routers.drive as drive_router

    files = [
        {"id": "file-1", "name": "Paper One.pdf", "mimeType": "application/pdf",
         "size": "1000", "category": "MSCE Maneb"},
        {"id": "file-2", "name": "Book One.pdf", "mimeType": "application/pdf",
         "size": "2000", "category": "Books"},
    ]

    calls = {"count": 0}

    def _fake_list_files_recursive(folder_id, max_depth=6, force_refresh=False):
        calls["count"] += 1
        return files

    monkeypatch.setattr(drive_service, "list_files_recursive", _fake_list_files_recursive)
    monkeypatch.setattr(drive_router, "list_files_recursive", _fake_list_files_recursive)
    monkeypatch.setattr(drive_router, "_section_folder_id", lambda section: "resolved-folder-id")
    return calls


@pytest.fixture()
def verified_user_token(client, db_session):
    """Registers + verifies a user, returns a valid bearer token string."""
    client.post("/auth/register", json={"name": "Test Student", "email": "student@gmail.com", "password": "hunter22"})

    from models import User
    db = db_session()
    user = db.query(User).filter(User.email == "student@gmail.com").first()
    code = user.verification_code
    db.close()

    client.post("/auth/verify", json={"email": "student@gmail.com", "code": code})
    resp = client.post(
        "/auth/login",
        data={"email": "student@gmail.com", "password": "hunter22"},
    )
    return resp.json()["access_token"]


def make_admin_user(db_session, *, email, role="owner", totp=False, suspended=False):
    """Create a verified admin directly in the DB. Returns (user_id, totp_secret)."""
    from admin_security import encrypt_totp_secret, new_totp_secret
    from auth import hash_password
    from models import User

    db = db_session()
    secret = new_totp_secret() if totp else None
    user = User(
        email=email,
        username=email.split("@", 1)[0],
        name=email.split("@", 1)[0].title(),
        hashed_password=hash_password("strong-password"),
        is_verified=True,
        role=role,
        suspended=suspended,
        signup_method="email",
        admin_totp_secret=encrypt_totp_secret(secret) if secret else None,
        admin_totp_enabled=totp,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    user_id = user.id
    db.close()
    return user_id, secret


def _admin_token(user_id, db_session, *, mfa=False):
    from auth import create_access_token
    from models import User

    db = db_session()
    token = create_access_token(
        db.query(User).filter_by(id=user_id).one(), mfa_verified=mfa
    )
    db.close()
    return token


def totp_code(secret, step=None):
    """RFC 6238 code for `secret` at a given 30s step (defaults to now)."""
    import base64
    import hashlib
    import hmac
    import struct
    import time as _time

    current = int((_time.time() if step is None else step))
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    digest = hmac.new(key, struct.pack(">Q", current), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


@pytest.fixture()
def admin_client(client):
    """The normal test client, named to make admin-contract tests self-describing."""
    return client


@pytest.fixture()
def admin_token(client, db_session):
    """Bearer token for a verified owner with TOTP enrolled (MFA-verified claims)."""
    user_id, _secret = make_admin_user(db_session, email="owner@gmail.com", role="owner", totp=True)
    return _admin_token(user_id, db_session, mfa=True)


@pytest.fixture()
def owner_factory(client, db_session):
    """Owner whose plaintext TOTP secret is available so a test can drive /auth/login.

    Returns a dict with email, password and `totp_for_step(step)`, since /auth/login
    requires a fresh, non-replayed code.
    """
    import time as _time

    user_id, secret = make_admin_user(db_session, email="ownerlogin@gmail.com", role="owner", totp=True)

    def totp_for_step(step):
        return totp_code(secret, step)

    return {
        "id": user_id,
        "email": "ownerlogin@gmail.com",
        "password": "strong-password",
        "secret": secret,
        "totp_for_step": totp_for_step,
        "current_step": lambda: int(_time.time() // 30),
    }
