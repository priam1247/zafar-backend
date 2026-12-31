"""Database-backed admin settings shared by quota and admin endpoints."""
from __future__ import annotations

import json
import logging
import threading
import time

from sqlalchemy.orm import Session

from config import settings
from models import AdminSiteSettings

LIMIT_KEYS = {
    "papers": ("daily_paper_limit", "paper"),
    "books": ("daily_book_limit", "book"),
    "notes": ("daily_notes_limit", "notes"),
    "marking_keys": ("daily_marking_keys_limit", "marking_keys"),
}


def get_admin_settings(db: Session) -> AdminSiteSettings | None:
    return db.query(AdminSiteSettings).filter(AdminSiteSettings.id == 1).first()


# --- maintenance flag cache ---------------------------------------------------
# The middleware in main.py runs on every request, so the flag is cached
# for a few seconds here; the admin PATCH that flips it busts the cache in
# the same request (see routers/admin.py), and the short TTL bounds any
# other staleness. A database failure reads as "not closed": a dead DB has
# its own 503s and must never be mistaken for a maintenance closure.
_MAINTENANCE_TTL_SECONDS = 5
_maintenance_state: dict[str, float | bool] = {"checked_at": 0.0, "closed": False}
_maintenance_lock = threading.Lock()


def maintenance_closed_cached() -> bool:
    now = time.monotonic()
    if now - float(_maintenance_state["checked_at"]) < _MAINTENANCE_TTL_SECONDS:
        return bool(_maintenance_state["closed"])
    with _maintenance_lock:
        now = time.monotonic()
        if now - float(_maintenance_state["checked_at"]) < _MAINTENANCE_TTL_SECONDS:
            return bool(_maintenance_state["closed"])
        closed = False
        try:
            from database import SessionLocal

            with SessionLocal() as db:
                row = get_admin_settings(db)
                closed = bool(row.maintenance) if row is not None else False
        except Exception:  # noqa: BLE001 - a DB problem must not close the site
            logging.getLogger(__name__).warning(
                "Could not read the maintenance flag; serving normally", exc_info=True
            )
            closed = False
        _maintenance_state["closed"] = closed
        _maintenance_state["checked_at"] = now
        return closed


def bust_maintenance_cache() -> None:
    """Force the next maintenance check to re-read the flag (settings PATCH
    calls this in the same request that commits the flip)."""
    with _maintenance_lock:
        _maintenance_state["checked_at"] = 0.0


def effective_limits(db: Session) -> dict[str, int]:
    row = get_admin_settings(db)
    stored = {}
    if row:
        try:
            stored = json.loads(row.limits_json or "{}")
        except (TypeError, ValueError):
            stored = {}
    return {
        key: int(stored.get(key, getattr(settings, attr)))
        for key, (attr, _) in LIMIT_KEYS.items()
    }


def category_limit(db: Session, quota_category: str) -> int:
    key = next((key for key, (_, category) in LIMIT_KEYS.items() if category == quota_category), None)
    if key is None:
        raise ValueError("Unknown quota category")
    return effective_limits(db)[key]


def public_settings(db: Session) -> dict:
    row = get_admin_settings(db)
    if row is None:
        return {"announcement": "", "maintenance": False, "featured": []}
    try:
        featured = json.loads(row.featured_json or "[]")
    except (TypeError, ValueError):
        featured = []
    return {
        "announcement": row.announcement,
        "maintenance": bool(row.maintenance),
        "featured": featured if isinstance(featured, list) else [],
    }
