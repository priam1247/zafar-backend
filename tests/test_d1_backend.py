"""
Tests for the Cloudflare D1 backend.

A FakeD1 transport runs each request's SQL on a real in-memory SQLite
database and returns the same JSON shape Cloudflare's query endpoint
documents. That exercises the whole driver (SQLAlchemy -> d1_dbapi -> transport)
without network access. Only the live Cloudflare endpoint is untested here.
"""
import datetime as dt
import importlib.util
import json
import logging
import os
import re
import sqlite3

import pytest
from sqlalchemy import create_engine, func, insert, select
from sqlalchemy.exc import IntegrityError as SAIntegrityError
from sqlalchemy.orm import sessionmaker

import d1_dbapi
import models  # noqa: F401 — registers tables on Base.metadata
from database import Base
from models import DownloadLog, User


class FakeD1(d1_dbapi._Transport):
    """Runs D1-shaped requests against a local SQLite database."""

    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.post_count = 0
        self.batch_count = 0

    def post(self, body: dict) -> dict:
        self.post_count += 1
        if "batch" in body:
            self.batch_count += 1
            statements = body["batch"]
        else:
            statements = [body]
        results = []
        self.db.execute("BEGIN")
        try:
            for st in statements:
                results.append(self._run(st["sql"], st.get("params", [])))
        except sqlite3.Error as exc:
            self.db.execute("ROLLBACK")
            return {"success": False, "errors": [{"message": str(exc)}], "messages": [], "result": []}
        self.db.execute("COMMIT")
        return {"success": True, "errors": [], "messages": [], "result": results}

    # D1 refuses most PRAGMAs with "not authorized: SQLITE_AUTH". This allowlist
    # is an assumption about which ones work; the app only needs table_info and
    # the index/foreign-key introspection SQLAlchemy uses.
    _ALLOWED_PRAGMAS = {"table_info", "index_list", "index_info", "foreign_key_list"}

    def _run(self, sql, params):
        match = re.match(r"^\s*PRAGMA\s+(?:(\w+)\s*\.\s*)?(\w+)", sql, re.IGNORECASE)
        if match and match.group(1) and match.group(1).lower() == "temp":
            raise sqlite3.DatabaseError("not authorized: SQLITE_AUTH")
        if match and match.group(2).lower() not in self._ALLOWED_PRAGMAS:
            raise sqlite3.DatabaseError("not authorized: SQLITE_AUTH")
        cur = self.db.execute(sql, params)
        rows = []
        if cur.description:
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        return {
            "success": True,
            "results": rows,
            "meta": {"changes": max(cur.rowcount, 0), "last_row_id": cur.lastrowid},
        }


@pytest.fixture()
def fake():
    return FakeD1()


@pytest.fixture()
def d1_engine(fake):
    engine = d1_dbapi.make_engine(fake)
    Base.metadata.create_all(bind=engine)
    yield engine


@pytest.fixture()
def d1_session(d1_engine):
    return sessionmaker(autocommit=False, autoflush=False, bind=d1_engine)


def test_orm_roundtrip_through_d1_driver(d1_session):
    created = dt.datetime(2026, 10, 18, 12, 0, 0)
    db = d1_session()
    user = User(username="u1", email="a@gmail.com", hashed_password="x",
                is_verified=True, created_at=created)
    db.add(user)
    db.commit()
    db.add(DownloadLog(user_id=user.id, file_id="f1", file_name="Paper.pdf",
                       category="paper", downloaded_at=created, confirmed=True))
    db.commit()
    db.close()

    db = d1_session()
    got = db.query(User).filter(User.email == "a@gmail.com").one()
    assert got.is_verified is True
    assert got.created_at == created
    count = db.query(func.count(DownloadLog.id)).filter(DownloadLog.user_id == got.id).scalar()
    assert count == 1
    db.close()


def test_unique_violation_raises_integrity_error(d1_session):
    db = d1_session()
    db.add(User(username="dup", email="dup@gmail.com", hashed_password="x"))
    db.commit()
    db.add(User(username="dup", email="other@gmail.com", hashed_password="x"))
    with pytest.raises(SAIntegrityError):
        db.commit()
    db.rollback()
    db.close()


def test_executemany_is_one_batch_request(d1_engine, fake):
    rows = [
        {"username": f"b{i}", "hashed_password": "x", "is_verified": False,
         "verification_attempts": 0, "reset_attempts": 0}
        for i in range(3)
    ]
    before = fake.batch_count
    with d1_engine.begin() as conn:
        conn.execute(User.__table__.insert(), rows)
    assert fake.batch_count == before + 1
    with d1_engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(User.__table__)).scalar_one() == 3


def test_transaction_statements_are_accepted_and_ignored():
    conn = d1_dbapi.connect(transport=FakeD1())
    cur = conn.cursor()
    cur.execute("BEGIN")
    cur.execute("COMMIT")
    cur.execute("ROLLBACK")
    conn.commit()
    conn.rollback()  # no writes yet, so no warning and no error


def test_rollback_after_write_logs_warning(caplog):
    conn = d1_dbapi.connect(transport=FakeD1())
    cur = conn.cursor()
    cur.execute("CREATE TABLE t (x INTEGER)")
    cur.execute("INSERT INTO t (x) VALUES (?)", (1,))
    with caplog.at_level(logging.WARNING, logger="d1_dbapi"):
        conn.rollback()
    assert any("already committed" in r.message for r in caplog.records)


def test_last_row_id_is_reported_for_inserts(d1_engine):
    with d1_engine.begin() as conn:
        result = conn.execute(
            User.__table__.insert().values(username="lr", hashed_password="x",
                                           is_verified=False, verification_attempts=0,
                                           reset_attempts=0)
        )
        assert result.inserted_primary_key[0] >= 1


def test_missing_credentials_fail_clearly():
    transport = d1_dbapi.D1HTTPTransport("", "", "")
    with pytest.raises(d1_dbapi.InterfaceError, match="CLOUDFLARE_API_TOKEN"):
        transport.send({"sql": "SELECT 1", "params": []})


def test_d1_transport_rejects_untrusted_endpoint():
    with pytest.raises(ValueError, match="D1 endpoint"):
        d1_dbapi.D1HTTPTransport(
            "account", "database", "secret-token",
            base_url="http://attacker.example/{account_id}/{database_id}",
        )


def test_unreachable_api_raises_operational_error():
    transport = d1_dbapi.D1HTTPTransport(
        "acc", "db", "token",
        base_url="http://127.0.0.1:9/{account_id}/{database_id}",
        timeout=2,
    )
    with pytest.raises(d1_dbapi.OperationalError):
        transport.send({"sql": "SELECT 1", "params": []})


def test_error_payload_is_classified():
    class Broken(d1_dbapi._Transport):
        def post(self, body):
            return {"success": False, "errors": [{"message": "near \"FROM\": syntax error"}]}

    with pytest.raises(d1_dbapi.ProgrammingError):
        Broken().send({"sql": "SELEC", "params": []})


def test_run_startup_migrations_on_d1(monkeypatch, d1_engine):
    import main
    monkeypatch.setattr(main, "engine", d1_engine)
    main._run_migrations()  # must not raise on a fresh D1-shaped schema


def _load_migration_module():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "migrate_database.py")
    spec = importlib.util.spec_from_file_location("migrate_database", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_copies_sqlite_data_into_d1(tmp_path, fake):
    migrate = _load_migration_module()

    source = create_engine(f"sqlite:///{tmp_path / 'src.db'}")
    Base.metadata.create_all(bind=source)
    with source.begin() as conn:
        conn.execute(insert(User), [
            {"id": 1, "username": "m1", "email": "m1@gmail.com", "hashed_password": "x",
             "is_verified": True, "verification_attempts": 0, "reset_attempts": 0},
            {"id": 2, "username": "m2", "email": "m2@gmail.com", "hashed_password": "x",
             "is_verified": False, "verification_attempts": 0, "reset_attempts": 0},
        ])
        conn.execute(insert(DownloadLog), [
            {"id": 1, "user_id": 1, "file_id": "f", "file_name": "p.pdf",
             "category": "paper", "confirmed": True},
        ])

    target = d1_dbapi.make_engine(fake)
    copied = migrate.copy_database(source, target, Base.metadata)
    assert copied == {
        "users": 2,
        "download_logs": 1,
        "email_send_counters": 0,
        "admin_audit_log": 0,
        "admin_requests": 0,
        "admin_reports": 0,
        "admin_site_settings": 0,
        "search_log": 0,
        "api_error_events": 0,
        "broadcast_images": 0,
        "broadcast_idempotency_keys": 0,
    }

    with target.connect() as conn:
        rows = conn.execute(select(User.id, User.email, User.is_verified).order_by(User.id)).all()
        assert [tuple(r) for r in rows] == [(1, "m1@gmail.com", True), (2, "m2@gmail.com", False)]
        log_user = conn.execute(select(DownloadLog.user_id)).scalar_one()
        assert log_user == 1  # foreign key preserved


def test_migration_refuses_nonempty_target(tmp_path, fake):
    migrate = _load_migration_module()

    source = create_engine(f"sqlite:///{tmp_path / 'src2.db'}")
    Base.metadata.create_all(bind=source)

    target = d1_dbapi.make_engine(fake)
    Base.metadata.create_all(bind=target)
    with target.begin() as conn:
        conn.execute(insert(User), [{"username": "exists", "hashed_password": "x",
                                     "is_verified": False, "verification_attempts": 0,
                                     "reset_attempts": 0}])

    with pytest.raises(RuntimeError, match="refusing to merge"):
        migrate.copy_database(source, target, Base.metadata)


def test_read_uncommitted_pragma_is_answered_locally(fake):
    """SQLAlchemy runs PRAGMA read_uncommitted on every new connection. D1 refuses
    it, so the driver must answer it itself (0 = read committed)."""
    conn = d1_dbapi.connect(transport=fake)
    cur = conn.cursor()
    cur.execute("PRAGMA read_uncommitted")
    assert cur.fetchone() == (0,)


def test_engine_connects_when_d1_refuses_pragmas(fake):
    """Regression: the first connection (dialect initialise) must not fail
    with 'not authorized: SQLITE_AUTH' from PRAGMA read_uncommitted."""
    engine = d1_dbapi.make_engine(fake)
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT 1").scalar_one() == 1


def test_other_refused_pragmas_still_fail_honestly(fake):
    conn = d1_dbapi.connect(transport=fake)
    cur = conn.cursor()
    with pytest.raises(d1_dbapi.OperationalError, match="SQLITE_AUTH"):
        cur.execute("PRAGMA journal_mode=WAL")


def test_table_xinfo_is_served_from_table_info(fake):
    """SQLAlchemy 2.x uses PRAGMA table_xinfo for get_columns on every startup.
    The driver must send table_info (which D1 allows) and add the 'hidden' column."""
    conn = d1_dbapi.connect(transport=fake)
    cur = conn.cursor()
    cur.execute('CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)')
    cur.execute('PRAGMA main.table_xinfo("t")')
    names = [d[0] for d in cur.description]
    assert names == ["cid", "name", "type", "notnull", "dflt_value", "pk", "hidden"]
    rows = cur.fetchall()
    assert [r[1] for r in rows] == ["id", "name"]
    assert all(r[-1] == 0 for r in rows)


def test_create_all_on_empty_d1_probes_temp_schema(fake):
    """Regression: on a fresh D1 database, SQLAlchemy's has_table() asks for
    PRAGMA main.table_info (empty), then PRAGMA temp.table_info. D1 refuses the
    temp one with SQLITE_AUTH, which crashed Koyeb startup."""
    engine = d1_dbapi.make_engine(fake)
    Base.metadata.create_all(bind=engine)  # must not raise
    with engine.connect() as conn:
        names = {r[0] for r in conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"users", "download_logs"} <= names


def test_has_table_is_false_for_missing_table_without_temp_error(fake):
    from sqlalchemy import inspect
    engine = d1_dbapi.make_engine(fake)
    assert inspect(engine).has_table("users") is False


def test_zero_row_select_keeps_column_names(fake):
    """Regression: D1 sends no column names for a SELECT with no rows. SQLAlchemy
    needs them, otherwise an ORM lookup that finds nothing raised
    NotImplementedError (login returned 500 for unknown emails)."""
    conn = d1_dbapi.connect(transport=fake)
    cur = conn.cursor()
    cur.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
    cur.execute("SELECT id, name AS label FROM t WHERE 0")
    assert [d[0] for d in cur.description] == ["id", "label"]
    assert cur.fetchall() == []


def test_zero_row_non_select_has_no_description(fake):
    conn = d1_dbapi.connect(transport=fake)
    cur = conn.cursor()
    cur.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    cur.execute("DELETE FROM t WHERE 0")
    assert cur.description is None


def test_orm_lookup_with_no_match_returns_none(d1_session):
    with d1_session() as db:
        found = db.query(User).filter(
            (User.email == "nobody@gmail.com") | (User.username == "nobody@gmail.com")
        ).first()
    assert found is None


@pytest.fixture()
def d1_client(d1_engine, monkeypatch):
    """The real FastAPI app, with its DB dependency pointed at D1."""
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import sessionmaker as _sm

    import main
    from database import get_db

    Session = _sm(bind=d1_engine, autoflush=False)

    def _override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = _override
    try:
        with TestClient(main.app) as client:
            yield client
    finally:
        main.app.dependency_overrides.pop(get_db, None)


def test_login_unknown_email_is_401_not_500(d1_client):
    resp = d1_client.post("/auth/login", data={"email": "nobody@gmail.com", "password": "123456"})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Incorrect email or password"


def test_login_with_verified_account_returns_token(d1_client, d1_session):
    from auth import hash_password
    with d1_session() as db:
        db.add(User(username="troy", email="troy@gmail.com", name="Troy",
                    hashed_password=hash_password("123456"), is_verified=True,
                    verification_attempts=0, reset_attempts=0))
        db.commit()
    resp = d1_client.post("/auth/login", data={"email": "troy@gmail.com", "password": "123456"})
    assert resp.status_code == 200
    assert resp.json()["access_token"]


def test_d1_admin_mutation_and_audit_share_one_atomic_batch(d1_engine, d1_session, fake, monkeypatch):
    import database
    from models import AdminAuditLog
    from routers.admin import _d1_audited_batch

    monkeypatch.setattr(database, "engine", d1_engine)
    with d1_session() as db:
        actor = User(username="audit-owner", email="audit-owner@gmail.com", hashed_password="x",
                     is_verified=True, role="owner", admin_totp_enabled=True)
        target = User(username="audit-target", email="audit-target@gmail.com", hashed_password="x",
                      is_verified=True)
        db.add_all([actor, target])
        db.commit()
        actor_id, target_id = actor.id, target.id
        before = fake.batch_count

        changed = _d1_audited_batch(
            db, actor, "user.suspend", str(target_id), {"reason": "test"},
            [("UPDATE users SET suspended = 1 WHERE id = ?", (target_id,))],
        )
        assert changed == 1
        assert fake.batch_count == before + 1
        assert db.query(User).filter_by(id=target_id).one().suspended is True
        audit = db.query(AdminAuditLog).filter_by(actor_user_id=actor_id).one()
        assert audit.action == "user.suspend"
        assert audit.target == str(target_id)


def _d1_owner(client_session_factory, *, suffix):
    """An MFA-enrolled owner on the fake D1, for admin-endpoint tests below."""
    from auth import hash_password

    with client_session_factory() as db:
        user = User(
            username=f"d1-owner-{suffix}", email=f"d1-owner-{suffix}@gmail.com",
            name="D1 Owner", hashed_password=hash_password("strong-password"),
            is_verified=True, role="owner", admin_totp_enabled=True,
            verification_attempts=0, reset_attempts=0,
        )
        db.add(user)
        db.commit()
        return user.id


def test_d1_refused_last_owner_delete_preserves_download_history(
    d1_client, d1_engine, d1_session, monkeypatch
):
    """AD-2: a refused guarded delete must not wipe the user's history first.

    The batch used to delete `download_logs` *before* the guarded user
    delete. A guarded DELETE matching zero rows is still a successful
    statement in an atomic batch, so when the guard refused (last owner),
    the logs were already gone — the user survived with their quota silently
    reset. Simulate the race behind the guard: `_keep_last_owner` passes
    with two owners, a concurrent demotion of the actor lands, and the
    guarded DELETE then matches nothing. The history removal must be
    conditional on the user row actually being gone.
    """
    import database
    import routers.admin as admin_router
    from sqlalchemy import text

    from auth import create_access_token
    from models import AdminAuditLog

    monkeypatch.setattr(database, "engine", d1_engine)
    monkeypatch.setattr(database, "IS_D1", True)

    actor_id = _d1_owner(d1_session, suffix="actor")
    target_id = _d1_owner(d1_session, suffix="target")
    with d1_session() as db:
        for i in range(2):
            db.add(DownloadLog(
                user_id=target_id, file_id=f"f{i}", file_name=f"Paper {i}.pdf",
                category="paper", confirmed=True,
            ))
        actor = db.query(User).filter_by(id=actor_id).one()
        headers = {"Authorization": f"Bearer {create_access_token(actor, mfa_verified=True)}"}
        db.commit()

    def _concurrent_demotion(db, target, *, deleting=False):
        db.execute(text("UPDATE users SET role = 'editor' WHERE id = :id"), {"id": actor_id})
        db.commit()
        db.expire_all()

    monkeypatch.setattr(admin_router, "_keep_last_owner", _concurrent_demotion)

    resp = d1_client.delete(f"/admin/users/{target_id}", headers=headers)
    assert resp.status_code == 409
    assert resp.headers["x-error-code"] == "last_owner"

    with d1_session() as db:
        assert db.query(User).filter_by(id=target_id).one().role == "owner"
        assert db.query(DownloadLog).filter_by(user_id=target_id).count() == 2
        assert db.query(AdminAuditLog).filter_by(
            action="user.delete", target=str(target_id)
        ).count() == 0


def test_d1_delete_removes_user_history_and_audits(d1_client, d1_engine, d1_session, monkeypatch):
    """The successful D1 delete still removes the user, their logs, and audits."""
    import database

    from auth import create_access_token, hash_password
    from models import AdminAuditLog

    monkeypatch.setattr(database, "engine", d1_engine)
    monkeypatch.setattr(database, "IS_D1", True)

    actor_id = _d1_owner(d1_session, suffix="deleter")
    with d1_session() as db:
        target = User(
            username="d1-student", email="d1-student@gmail.com", name="D1 Student",
            hashed_password=hash_password("strong-password"), is_verified=True,
            verification_attempts=0, reset_attempts=0,
        )
        db.add(target)
        db.commit()
        target_id = target.id
        db.add(DownloadLog(
            user_id=target_id, file_id="f1", file_name="Paper.pdf",
            category="paper", confirmed=True,
        ))
        actor = db.query(User).filter_by(id=actor_id).one()
        headers = {"Authorization": f"Bearer {create_access_token(actor, mfa_verified=True)}"}
        db.commit()

    resp = d1_client.delete(f"/admin/users/{target_id}", headers=headers)
    assert resp.status_code == 204

    with d1_session() as db:
        assert db.query(User).filter_by(id=target_id).first() is None
        assert db.query(DownloadLog).filter_by(user_id=target_id).count() == 0
        audit = db.query(AdminAuditLog).filter_by(action="user.delete", target=str(target_id)).one()
        assert audit.actor_user_id == actor_id


def _scripted_transport(monkeypatch, responses):
    """D1HTTPTransport over a fake HTTPConnection that records keep-alive use."""
    import http.client as http_client

    opened = {"connections": 0, "requests": 0, "closed": 0}

    class FakeResponse:
        def __init__(self, status, body):
            self.status = status
            self._body = json.dumps(body).encode()

        def read(self):
            return self._body

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            opened["connections"] += 1
            self.closed = False
            self._queue = list(responses)

        def request(self, method, path, body=None, headers=None):
            opened["requests"] += 1

        def getresponse(self):
            status, payload = self._queue.pop(0)
            return FakeResponse(status, payload)

        def close(self):
            self.closed = True
            opened["closed"] += 1

    monkeypatch.setattr(http_client, "HTTPSConnection", FakeConnection)
    monkeypatch.setattr(d1_dbapi.D1HTTPTransport, "_backoff", staticmethod(lambda attempt: None))
    return d1_dbapi.D1HTTPTransport(
        "acc", "db", "token", base_url="https://api.cloudflare.com/client/v4/{account_id}/{database_id}"
    ), opened


def test_transport_reuses_one_connection_across_statements(monkeypatch):
    """M-11: one TLS handshake per statement was several RTTs of pure latency."""
    transport, opened = _scripted_transport(
        monkeypatch,
        [((200, {"success": True, "result": [{"success": True}]}))] * 3,
    )
    for _ in range(3):
        transport.send({"sql": "SELECT 1", "params": []})
    assert opened["requests"] == 3
    assert opened["connections"] == 1, "a kept-alive socket must serve every statement"
    transport.close()
    assert opened["closed"] == 1


def test_transport_retries_429_with_a_fresh_connection(monkeypatch):
    transport, opened = _scripted_transport(
        monkeypatch,
        [
            (429, {"success": False, "errors": [{"message": "rate limited"}]}),
            (200, {"success": True, "result": [{"success": True}]}),
        ],
    )
    assert transport.send({"sql": "SELECT 1", "params": []}) == [{"success": True}]
    assert opened["requests"] == 2


def test_transport_does_not_retry_a_bad_request(monkeypatch):
    """A 4xx is our SQL's fault; retrying it just burns the D1 daily budget."""
    transport, opened = _scripted_transport(
        monkeypatch,
        [(400, {"success": False, "errors": [{"message": "near \"SELEC\": syntax error"}]})],
    )
    with pytest.raises(d1_dbapi.ProgrammingError):
        transport.send({"sql": "SELEC", "params": []})
    assert opened["requests"] == 1


def _resetting_transport(monkeypatch, fail_first_only=False):
    """Transport whose connections reset during request(); optionally the
    second connection answers a well-formed D1 success."""
    import http.client as http_client

    opened = {"connections": 0, "requests": 0}

    class ResetConnection:
        def __init__(self, *args, **kwargs):
            opened["connections"] += 1
            self.dead = not fail_first_only or opened["connections"] == 1

        def request(self, method, path, body=None, headers=None):
            opened["requests"] += 1
            if self.dead:
                raise ConnectionResetError("connection reset by peer")

        def getresponse(self):
            class _Response:
                status = 200

                def read(self):
                    return b'{"success": true, "result": [{"success": true, "results": []}]}'

            return _Response()

        def close(self):
            pass

    monkeypatch.setattr(http_client, "HTTPSConnection", ResetConnection)
    monkeypatch.setattr(d1_dbapi.D1HTTPTransport, "_backoff", staticmethod(lambda attempt: None))
    transport = d1_dbapi.D1HTTPTransport(
        "acc", "db", "token",
        base_url="https://api.cloudflare.com/client/v4/{account_id}/{database_id}",
    )
    return transport, opened


def test_transport_never_replays_a_write_whose_reply_was_lost(monkeypatch):
    """DB02: a reset after the request was sent is ambiguous for a write —
    the INSERT may already have landed, so replaying duplicates rows."""
    transport, opened = _resetting_transport(monkeypatch)
    with pytest.raises(d1_dbapi.OperationalError):
        transport.send({"sql": "INSERT INTO t VALUES (1)", "params": []})
    assert opened["requests"] == 1, "a write is sent exactly once"


def test_transport_retries_a_read_whose_reply_was_lost(monkeypatch):
    """DB02 counterpart: reads are idempotent, so a lost reply still retries."""
    transport, opened = _resetting_transport(monkeypatch, fail_first_only=True)
    result = transport.send({"sql": "SELECT 1", "params": []})
    assert result == [{"success": True, "results": []}]
    assert opened["requests"] == 2


def test_second_boot_does_not_re_run_migrations(monkeypatch, d1_engine, fake):
    """M-14: a repeat deploy must not burn D1 statements on no-op DDL."""
    import main

    monkeypatch.setattr(main, "engine", d1_engine)
    main._run_migrations()
    after_first = fake.post_count
    assert after_first > 1

    main._run_migrations()
    second_boot_cost = fake.post_count - after_first
    # One marker read, the inspector's reflection for the three tables the
    # required-column guard checks, the two retention DELETEs, the
    # broadcast-key prune (has_table + DELETE) and the deletion-purge
    # SELECT -- versus
    # ~20 DDL/DML statements on every previous boot. The guard and the
    # pruning are deliberate (a stale marker must not skip missing columns,
    # and retention must not depend on a migration running), so the bound
    # counts all of those calls, not the old <=4.
    assert second_boot_cost <= 11, f"second boot cost {second_boot_cost} D1 calls"


def test_migration_marker_records_the_current_version(monkeypatch, d1_engine):
    import main
    from sqlalchemy import text as sql

    monkeypatch.setattr(main, "engine", d1_engine)
    main._run_migrations()
    with d1_engine.connect() as conn:
        versions = [row[0] for row in conn.execute(sql("SELECT version FROM schema_meta"))]
    assert versions == [main.MIGRATION_VERSION]


def test_new_migration_version_runs_the_steps_again(monkeypatch, d1_engine, fake):
    """A real schema change must still be applied on an already-migrated DB."""
    import main

    monkeypatch.setattr(main, "engine", d1_engine)
    main._run_migrations()
    after_first = fake.post_count

    monkeypatch.setattr(main, "MIGRATION_VERSION", "2027-01-01")
    main._run_migrations()
    assert fake.post_count - after_first > 1, "a new version must not be skipped"


def test_gmail_alias_merge_reports_what_it_deleted(tmp_path, caplog):
    """N1's migration deletes rows; the deploy log must name them."""
    import logging

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    import main as main_module

    engine = create_engine(f"sqlite:///{tmp_path/'aliases.db'}")
    models.Base.metadata.create_all(bind=engine)
    with Session(engine) as setup:
        setup.add_all([
            models.User(email="alias@gmail.com", username="a1", name="A",
                        hashed_password="x", is_verified=True),
            models.User(email="a.l.i.a.s@gmail.com", username="a2", name="A",
                        hashed_password="x", is_verified=False),
            models.User(email="alias+zafar@googlemail.com", username="a3", name="A",
                        hashed_password="x", is_verified=False),
        ])
        setup.commit()
        ids = [row.id for row in setup.query(models.User).order_by(models.User.id)]

    with caplog.at_level(logging.WARNING, logger="main"):
        with engine.connect() as conn:
            main_module._canonicalise_existing_gmail_rows(conn)
            conn.commit()

    with Session(engine) as check:
        remaining = check.query(models.User).all()
    engine.dispose()

    assert len(remaining) == 1
    assert remaining[0].email == "alias@gmail.com"
    assert str(ids[0]) in caplog.text and "merged" in caplog.text
