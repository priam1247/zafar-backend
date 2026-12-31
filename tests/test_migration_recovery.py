"""A schema marker must never be trusted over the columns that actually exist.

The live incident this pins down: a release added `reset_attempts_at` to the
migration steps but reused the version string an earlier release had already
written. `_run_migrations()` therefore returned early, the column was never
created, and every request that touched it answered 503. The browser showed
"the server did not answer", which pointed at the network rather than the schema.

Two separate bugs, both covered here:
  1. the version marker won over a missing required column;
  2. writing the marker was not idempotent, so the recovery path crashed on boot
     with a UNIQUE violation. That path had never been reachable before.
"""
from __future__ import annotations

import pytest
from sqlalchemy import create_engine, inspect, text

import main


@pytest.fixture
def engine(tmp_path, monkeypatch):
    """A file-backed engine, matching production far more closely than :memory:."""
    eng = create_engine(f"sqlite:///{tmp_path / 'schema.db'}")
    monkeypatch.setattr(main, "engine", eng)
    main.Base.metadata.create_all(bind=eng)
    yield eng
    eng.dispose()


def _columns(engine):
    return {c["name"] for c in inspect(engine).get_columns("users")}


def _mark_current(engine):
    """Leave the marker claiming this version is fully applied."""
    with engine.connect() as conn:
        conn.execute(text("CREATE TABLE IF NOT EXISTS schema_meta (version VARCHAR PRIMARY KEY, applied_at TIMESTAMP)"))
        conn.execute(text("DELETE FROM schema_meta"))
        conn.execute(
            text("INSERT INTO schema_meta (version, applied_at) VALUES (:v, :a)"),
            {"v": main.MIGRATION_VERSION, "a": "2026-12-05"},
        )
        conn.commit()


def _drop_role_column(engine):
    with engine.connect() as conn:
        conn.execute(text("ALTER TABLE users DROP COLUMN reset_attempts_at"))
        conn.commit()


def test_a_current_marker_alone_does_not_skip_a_missing_column(engine):
    """The exact live failure: marker current, column absent."""
    _drop_role_column(engine)
    _mark_current(engine)
    assert "reset_attempts_at" not in _columns(engine)

    main._run_migrations()

    assert "reset_attempts_at" in _columns(engine), (
        "the marker said applied, but the column it promised does not exist"
    )


def test_the_recovery_path_can_run_twice_without_crashing(engine):
    """Writing the marker must be an upsert. A plain INSERT here raised
    UNIQUE constraint failed and killed the app during startup."""
    _drop_role_column(engine)
    _mark_current(engine)

    main._run_migrations()
    assert "reset_attempts_at" in _columns(engine)

    # Second boot: nothing missing now, marker current, so it must be a no-op
    # that neither raises nor duplicates the row.
    main._run_migrations()
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT version FROM schema_meta")).all()
    assert [row[0] for row in rows] == [main.MIGRATION_VERSION]


def test_a_current_and_complete_schema_is_skipped(engine):
    """The fast path must still exist: a second boot must not re-run the steps."""
    _mark_current(engine)
    before = _columns(engine)

    main._run_migrations()

    assert _columns(engine) == before


def test_the_required_column_check_catches_the_column_being_added_later(engine):
    """If a future release adds a step without bumping the version, this guard is
    the only thing standing between the deploy and a 503 per request."""
    assert main.MIGRATION_VERSION
    _drop_role_column(engine)
    _mark_current(engine)
    main._run_migrations()
    assert {"reset_attempts_at"} <= _columns(engine)


def test_canonicalisation_never_deletes_without_a_verified_survivor(tmp_path):
    """DB07: a startup migration must not delete accounts on its own
    authority. Two unverified spellings of one inbox both survive; a
    verified alias absorbs the unverified holder of the canonical spelling."""
    from sqlalchemy.orm import Session

    import models

    eng = create_engine(f"sqlite:///{tmp_path / 'aliases.db'}")
    models.Base.metadata.create_all(bind=eng)
    with Session(eng) as setup:
        setup.add_all([
            models.User(email="pair@gmail.com", username="p1", name="P",
                        hashed_password="x", is_verified=False),
            models.User(email="p.a.i.r@gmail.com", username="p2", name="P",
                        hashed_password="x", is_verified=False),
            models.User(email="solo@gmail.com", username="s1", name="S",
                        hashed_password="x", is_verified=False),
            models.User(email="s.o.l.o@gmail.com", username="s2", name="S",
                        hashed_password="x", is_verified=True),
        ])
        setup.commit()

    with eng.connect() as conn:
        main._canonicalise_existing_gmail_rows(conn)
        conn.commit()

    with Session(eng) as check:
        remaining = {u.email: u.username for u in check.query(models.User).all()}
    eng.dispose()

    assert remaining == {
        "pair@gmail.com": "p1",        # untouched: no verified survivor
        "p.a.i.r@gmail.com": "p2",     # untouched
        "solo@gmail.com": "s2",        # verified alias won the canonical name
    }


def test_boot_purge_removes_expired_deletions_and_anonymises_audit(engine):
    """DELETE /auth/me grace expiry: the boot sweep deletes the account and
    its download history, anonymises (not deletes) its audit rows, and
    leaves accounts still inside the grace window untouched."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy.orm import Session

    import models

    expired_at = datetime.now(timezone.utc) - timedelta(days=8)
    fresh_at = datetime.now(timezone.utc) - timedelta(days=1)
    with Session(engine) as setup:
        setup.add_all([
            models.User(email="gone@gmail.com", username="gone", name="Gone",
                        hashed_password="x", is_verified=True,
                        deletion_requested_at=expired_at),
            models.User(email="waiting@gmail.com", username="waiting", name="Waiting",
                        hashed_password="x", is_verified=True,
                        deletion_requested_at=fresh_at),
        ])
        setup.commit()
        gone_id = setup.query(models.User).filter_by(email="gone@gmail.com").one().id
        waiting_id = setup.query(models.User).filter_by(email="waiting@gmail.com").one().id
        setup.add(models.DownloadLog(user_id=gone_id, file_id="f1", file_name="P.pdf",
                                     category="paper", confirmed=True))
        setup.add(models.AdminAuditLog(actor_user_id=gone_id, actor_email="gone@gmail.com",
                                       action="settings.update", target="site"))
        setup.commit()

    main._purge_pending_deletions(engine)

    with Session(engine) as check:
        assert check.query(models.User).filter_by(id=gone_id).first() is None
        assert check.query(models.User).filter_by(id=waiting_id).first() is not None
        assert check.query(models.DownloadLog).filter_by(user_id=gone_id).count() == 0
        audit = check.query(models.AdminAuditLog).filter_by(action="settings.update").one()
        assert audit.actor_user_id == 0
        assert audit.actor_email == ""
