from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base

from config import settings

# Two supported backends, picked by DATABASE_URL:
#   "d1"            -> Cloudflare D1 over its REST API (see d1_dbapi.py)
#   "sqlite:///..." -> local SQLite file (WAL mode, for a server with a disk)
#
# Postgres is deliberately NOT supported. This app's data layer depends on
# SQLite/D1 semantics in three places that do not port: cursor.lastrowid for the
# quota reservation, `ON CONFLICT ... DO UPDATE ... WHERE` in the email counter,
# and the D1 atomic batch used for audited admin mutations. D1 is documented as
# the production database (docs/DEPLOY_D1.md). Accepting a postgresql:// URL
# used to fail silently at request time — and on the download path it failed
# *open*, handing out unlimited downloads. Refuse it at import so a misconfigured
# deploy refuses to boot instead of quietly mis-accounting quotas.
_DATABASE_URL = settings.database_url.strip()
IS_D1 = _DATABASE_URL == "d1"
is_sqlite = _DATABASE_URL.startswith("sqlite")

if not (IS_D1 or is_sqlite):
    scheme = _DATABASE_URL.split(":", 1)[0] or "(empty)"
    raise RuntimeError(
        f"DATABASE_URL scheme '{scheme}' is not supported. "
        "Use 'd1' for Cloudflare D1 or 'sqlite:///path/to/file.db'."
    )

if IS_D1:
    import d1_dbapi

    engine = d1_dbapi.make_engine(
        d1_dbapi.D1HTTPTransport(
            settings.cloudflare_account_id,
            settings.d1_database_id,
            settings.cloudflare_api_token,
        )
    )
else:
    engine = create_engine(
        _DATABASE_URL,
        # check_same_thread=False so FastAPI's threadpool workers can share the
        # connection; timeout/busy_timeout make a concurrent writer wait for the
        # lock instead of raising "database is locked".
        connect_args={"check_same_thread": False, "timeout": 15},
        pool_pre_ping=False,
    )

if is_sqlite:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")    # readers don't block writers
        cur.execute("PRAGMA synchronous=NORMAL")  # safe under WAL, ~10x faster writes
        cur.execute("PRAGMA cache_size=-8000")    # up to 8MB page cache
        cur.execute("PRAGMA temp_store=MEMORY")
        cur.execute("PRAGMA busy_timeout=15000")  # wait instead of "database is locked"
        # Enforce foreign keys like D1 does. Without this, SQLite silently
        # allowed deleting a parent row over live children — the exact
        # delete-order bug that only ever surfaced in production.
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """FastAPI dependency — yields a DB session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
