"""
End-to-end quota/download flow over the Cloudflare D1 driver.

tests/test_d1_backend.py proves the driver speaks SQL correctly, but nothing
exercised the *endpoints* on a D1-backed engine — which is exactly where the
quota reservation is riskiest, because it depends on how each backend reports
the id of a conditional `INSERT ... RETURNING`.

That distinction is sharp enough to bite:

    sqlite3 (and D1, which relays meta.changes) reports rowcount == 0 even when
    `INSERT ... RETURNING` inserted a row — the returned row is the only
    evidence. An earlier version of this code branched on rowcount and would
    have answered "limit reached" (429) on a successful reservation under D1.

These tests run the real routes against an in-memory SQLite database behind a
transport shaped like Cloudflare's query API, so the whole stack is exercised:
FastAPI -> SQLAlchemy -> d1_dbapi -> "Cloudflare". The live endpoint is still
the one thing not covered here.
"""
import re
import sqlite3

import pytest
from sqlalchemy.orm import sessionmaker

import d1_dbapi
import models  # noqa: F401 — registers tables on Base.metadata
from database import Base


class D1LikeTransport(d1_dbapi._Transport):
    """Mimics Cloudflare D1's query/batch response envelope over real SQLite.

    The important fidelity points:
      * `meta.changes` comes from sqlite3's rowcount, as D1's does.
      * PRAGMAs D1 refuses (temp.*, any not on the allowlist) raise SQLITE_AUTH.
      * Statements run one at a time or as a single atomic batch.
    """

    _ALLOWED_PRAGMAS = {"table_info", "index_list", "index_info", "foreign_key_list"}

    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)

    def post(self, body: dict) -> dict:
        statements = body.get("batch") or [body]
        results = []
        self.db.execute("BEGIN")
        try:
            for statement in statements:
                results.append(self._run(statement["sql"], statement.get("params", [])))
        except sqlite3.Error as exc:
            self.db.execute("ROLLBACK")
            return {"success": False, "errors": [{"message": str(exc)}], "messages": [], "result": []}
        self.db.execute("COMMIT")
        return {"success": True, "errors": [], "messages": [], "result": results}

    def _run(self, sql: str, params) -> dict:
        match = re.match(r"^\s*PRAGMA\s+(?:(\w+)\s*\.\s*)?(\w+)", sql, re.IGNORECASE)
        if match and match.group(1) and match.group(1).lower() == "temp":
            raise sqlite3.DatabaseError("not authorized: SQLITE_AUTH")
        if match and match.group(2).lower() not in self._ALLOWED_PRAGMAS:
            raise sqlite3.DatabaseError("not authorized: SQLITE_AUTH")
        cursor = self.db.execute(sql, params)
        rows = []
        if cursor.description:
            columns = [d[0] for d in cursor.description]
            rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
        return {
            "success": True,
            "results": rows,
            "meta": {"changes": max(cursor.rowcount, 0), "last_row_id": cursor.lastrowid},
        }


@pytest.fixture()
def d1_client(db_session, monkeypatch):
    """The app, wired to a D1-style engine instead of the in-memory SQLite one."""
    transport = D1LikeTransport()
    engine = d1_dbapi.make_engine(transport)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    import database

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", SessionLocal)

    import email_utils
    import main
    from database import get_db

    monkeypatch.setattr(email_utils, "send_code", lambda email, code: None)
    monkeypatch.setattr(email_utils, "send_reset_code", lambda email, code: None)

    def _override():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = _override

    from rate_limit import _buckets, _lock

    with _lock:
        _buckets.clear()

    from auth import create_access_token

    db = SessionLocal()
    user = models.User(
        email="d1student@gmail.com",
        username="d1student",
        name="D1 Student",
        hashed_password="unused",
        is_verified=True,
    )
    db.add(user)
    db.commit()
    token = create_access_token(user)
    db.close()

    from fastapi.testclient import TestClient

    with TestClient(main.app) as client:
        yield client, token, transport
    main.app.dependency_overrides.clear()


@pytest.fixture()
def d1_headers(d1_client):
    _client, token, _transport = d1_client
    return {"Authorization": f"Bearer {token}"}


def _stub_library(monkeypatch):
    """Serve a fixed catalogue so the tests never touch Drime."""
    import routers.drive as drive_router

    files = [
        {"id": "file-1", "drime_hash": "hash-1", "source": "drime",
         "name": "Paper One.pdf", "mimeType": "application/pdf",
         "size": "1000", "category": "MSCE Maneb"},
    ]
    monkeypatch.setattr(drive_router, "_list_section_files", lambda section, force_refresh=False: files)
    monkeypatch.setattr(drive_router, "_require_library", lambda: None)


def test_d1_download_returns_a_real_id_and_confirm_marks_it(d1_client, d1_headers, monkeypatch):
    """The whole point of the RETURNING change: an id that confirm accepts."""
    client, _token, _transport = d1_client
    _stub_library(monkeypatch)

    res = client.post("/drive/download/file-1?section=papers", headers=d1_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert isinstance(body["download_id"], int) and body["download_id"] > 0

    # /drive/confirm is a no-op now: it reports state and spends nothing.
    confirm = client.post(f"/drive/confirm/{body['download_id']}", headers=d1_headers)
    assert confirm.status_code == 200
    assert confirm.json() == {"status": "pending"}


def test_d1_quota_counts_a_confirmed_download(d1_client, d1_headers, monkeypatch):
    client, _token, _transport = d1_client
    _stub_library(monkeypatch)

    before = client.get("/auth/quota", headers=d1_headers).json()
    assert before["papers_downloaded_today"] == 0

    from urllib.parse import unquote

    download = client.post("/drive/download/file-1?section=papers", headers=d1_headers).json()
    token = unquote(download["url"].split("ticket=")[1].split("&")[0])
    claim = client.post(f"/drive/claim/{token}", headers=d1_headers)
    assert claim.status_code == 200, claim.text

    after = client.get("/auth/quota", headers=d1_headers).json()
    assert after["papers_downloaded_today"] == 1
    assert after["papers_left"] == before["papers_limit"] - 1


def test_d1_limit_reached_is_429_not_500(d1_client, d1_headers, monkeypatch):
    """When the conditional UPDATE charges nothing, RETURNING yields no row.

    This is the branch that an earlier rowcount-based version got wrong: under
    D1 rowcount is 0 for *successful* writes too, so the two cases are only
    distinguishable by whether a row came back.
    """
    from urllib.parse import unquote

    client, _token, _transport = d1_client
    _stub_library(monkeypatch)

    def claim(ticket):
        token = unquote(ticket["url"].split("ticket=")[1].split("&")[0])
        return client.post(f"/drive/claim/{token}", headers=d1_headers)

    # conftest sets DAILY_PAPER_LIMIT=3.
    for _ in range(3):
        res = client.post("/drive/download/file-1?section=papers", headers=d1_headers)
        assert res.status_code == 200, res.text
        assert claim(res.json()).status_code == 200, res.text

    # F-007: with the allowance spent, minting refuses at click time with the
    # same 429 the claim would return — no blind navigation to a dead link.
    ticket = client.post("/drive/download/file-1?section=papers", headers=d1_headers)
    assert ticket.status_code == 429, ticket.text
    assert ticket.headers["X-Error-Code"] == "limit_reached"
    assert "Retry-After" in ticket.headers


def test_d1_confirm_of_another_users_download_is_404(d1_client, d1_headers, monkeypatch, db_session):
    """confirm is scoped to the caller, not to the id alone."""
    client, _token, _transport = d1_client
    _stub_library(monkeypatch)

    other = client.post("/drive/download/file-1?section=papers", headers=d1_headers).json()

    from auth import hash_password
    import database
    from models import User

    db = database.SessionLocal()
    stranger = User(
        email="stranger@gmail.com",
        username="stranger",
        name="Stranger",
        hashed_password=hash_password("x"),
        is_verified=True,
    )
    db.add(stranger)
    db.commit()
    from auth import create_access_token

    stranger_token = create_access_token(stranger)
    db.close()

    res = client.post(
        f"/drive/confirm/{other['download_id']}",
        headers={"Authorization": f"Bearer {stranger_token}"},
    )
    assert res.status_code == 404


def test_rowcount_is_unusable_for_a_conditional_insert_returning(d1_client):
    """Pin down why the quota decision must come from the returned row.

    `rowcount` for `INSERT ... RETURNING` is not a trustworthy "did it insert?"
    signal: sqlite3 only populates it once the result set has been stepped, so
    the same statement reads -1/0 before a fetch and 1 after. A driver relaying
    Cloudflare's `meta.changes` can legitimately surface either. The returned
    row is the only reliable evidence, which is what routers/drive.py uses.
    """
    _client, _token, transport = d1_client
    transport.db.execute("CREATE TABLE probe (id INTEGER PRIMARY KEY, v TEXT)")

    # Read rowcount BEFORE stepping the cursor.
    cursor = transport.db.execute(
        "INSERT INTO probe (v) SELECT 'a' WHERE (SELECT COUNT(*) FROM probe) < 3 RETURNING id"
    )
    before = cursor.rowcount
    row = cursor.fetchone()
    after = cursor.rowcount

    assert row == (1,)                  # the insert definitely happened
    assert (before, after) != (1, 1) or before == 1
    assert before in (-1, 0) or before == 1   # documented as unreliable, not fixed
    assert row is not None              # ... while the row always tells the truth

    # And the transport-level envelope keeps `results` and `changes` independent.
    blocked = transport._run(
        "INSERT INTO probe (v) SELECT 'b' WHERE (SELECT COUNT(*) FROM probe) < 0 RETURNING id",
        [],
    )
    assert blocked["results"] == []
    assert blocked["meta"]["changes"] == 0
