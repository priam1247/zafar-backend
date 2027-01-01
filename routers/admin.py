"""Admin API: database-backed views and audited mutations only."""
from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, File, Header, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, Field, StrictInt, field_validator
from sqlalchemy import func, or_, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import database
from auth import get_current_user
from config import settings
from email_utils import deliver_reset_code, send_broadcast
from errors import APIError
from models import (
    AdminAuditLog,
    BroadcastIdempotencyKey,
    AdminReport,
    AdminRequest,
    AdminSiteSettings,
    ApiErrorEvent,
    BroadcastImage,
    DownloadLog,
    SearchLog,
    User,
)
from routers.auth import _hash_code, _new_code
from routers.drive import SECTIONS, _list_section_files, _resolve_thumbnail_file, library_index
from rate_limit import limit_request
from site_settings import LIMIT_KEYS, bust_maintenance_cache, effective_limits, get_admin_settings
from thumbnails import ThumbnailError, get_thumbnail

router = APIRouter(prefix="/admin", tags=["admin"])
logger = logging.getLogger(__name__)
_ADMIN_ROLES = {"owner", "editor", "viewer"}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def admin_access(*roles: str):
    allowed = set(roles)

    def dependency(request: Request, user: User = Depends(get_current_user)) -> User:
        if user.role not in _ADMIN_ROLES or (allowed and user.role not in allowed):
            raise APIError(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This admin action is not allowed for this account",
                code="admin_forbidden",
            )
        return user

    return dependency


def _d1_audited_batch(
    db: Session,
    actor: User,
    action: str,
    target: str,
    detail: dict | None,
    statements: list[tuple[str, tuple]],
    *,
    audit_after: int = 1,
) -> int:
    """Run mutation SQL and its audit insert in one Cloudflare D1 batch.

    The audit insert runs after the first `audit_after` statements, so its
    `changes() > 0` predicate reflects the statement that decides success (the
    mutation), and the return value is that statement's change count. The
    default of 1 is the ordinary shape — one mutation, then its audit. A caller
    with a follow-up statement (delete_user removes the download history only
    once the guarded user delete has succeeded) puts the mutation first and the
    follow-up second, and the audit still sits between them.
    """
    raw = database.engine.raw_connection()
    try:
        connection = raw.driver_connection
        audit_sql = (
            "INSERT INTO admin_audit_log "
            "(at, actor_user_id, actor_email, action, target, detail) "
            "SELECT ?, ?, ?, ?, ?, ? WHERE changes() > 0"
        )
        audit_params = (
            datetime.now(timezone.utc), actor.id, actor.email or "", action, target,
            json.dumps(detail or {}, separators=(",", ":"), sort_keys=True),
        )
        batch = list(statements)
        batch.insert(audit_after, (audit_sql, audit_params))
        results = connection.execute_batch(batch)
        changed = int((results[audit_after - 1].get("meta") or {}).get("changes") or 0)
    finally:
        raw.close()
    db.expire_all()
    return changed


def _audit(db: Session, actor: User, action: str, target: str, detail: dict | None = None) -> None:
    db.add(AdminAuditLog(
        actor_user_id=actor.id,
        actor_email=actor.email or "",
        action=action,
        target=target,
        detail=json.dumps(detail or {}, separators=(",", ":"), sort_keys=True),
    ))


def _user_out(db: Session, user: User, downloads: int | None = None) -> dict:
    if downloads is None:
        downloads = db.query(func.count(DownloadLog.id)).filter(
            DownloadLog.user_id == user.id, DownloadLog.confirmed.is_(True)
        ).scalar() or 0
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "suspended": bool(user.suspended),
        "is_verified": bool(user.is_verified),
        "signup_method": user.signup_method,
        "created_at": _iso(user.created_at),
        "last_active_at": _iso(user.last_active_at),
        "downloads": int(downloads),
    }


def _keep_last_owner(db: Session, target: User, *, deleting: bool = False) -> None:
    """Refuse to remove/suspend the only active owner.

    `with_for_update()` is silently ignored by SQLite (and by the D1 driver,
    which cannot hold a transaction across statements at all), so on those
    backends this check-then-write is a TOCTOU: two concurrent requests could
    each see two owners and both suspend one. It is only a guard on engines that
    actually lock the rows -- so it is a *fast path* for a clear error, not the
    safety net. The safety net is the conditional UPDATE/DELETE in `_owner_guard_sql`
    below, which the D1 path already used; every backend uses it now.
    """
    if target.role == "owner":
        active_owners = db.query(User.id).filter(
            User.role == "owner", User.suspended.is_(False)
        ).with_for_update().all()
        count = len(active_owners)
        if count <= 1 and (deleting or target.suspended is False):
            raise APIError(409, "The last active owner cannot be removed or suspended", "last_owner")


# Applied inside the mutating statement itself, so the "is this the last owner?"
# answer and the write that depends on it are one atomic step on every backend:
# SQLite serialises the statement, D1 runs it as a single statement, and Postgres
# sees the sub-select in the same statement snapshot.
def _owner_guard(placeholder: str) -> str:
    """`placeholder` is "?" for the D1 batch (qmark) and ":guard" for text() SQL."""
    return (
        "(role IS NULL OR role <> 'owner' OR " + placeholder + " = 0 "
        "OR (SELECT COUNT(*) FROM users WHERE role = 'owner' AND suspended = 0) > 1)"
    )


class SuspendBody(BaseModel):
    suspended: bool
    reason: str | None = Field(default=None, max_length=500)


class RoleBody(BaseModel):
    role: Literal["owner", "editor", "viewer"] | None


class StatusBody(BaseModel):
    status: str


class SettingsBody(BaseModel):
    announcement: str | None = Field(default=None, max_length=240)
    maintenance: bool | None = None
    featured: list[str] | None = Field(default=None, max_length=100)
    limits: dict[str, StrictInt] | None = None

    @field_validator("announcement")
    @classmethod
    def clean_announcement(cls, value):
        # An explicit null means "clear the announcement" (the ORM path has
        # always coerced it to ""); normalise here so the D1 upsert never
        # writes NULL into the NOT NULL column.
        return "" if value is None else value

    @field_validator("maintenance")
    @classmethod
    def clean_maintenance(cls, value):
        # Null is not a maintenance state. Coercing it to False (the ORM
        # path's old bool(None)) would silently reopen the site on a client
        # that sent null meaning "unset"; refuse it instead.
        if value is None:
            raise ValueError("maintenance must be true or false, not null")
        return value

    @field_validator("featured")
    @classmethod
    def clean_featured(cls, value):
        if value is not None and any(not isinstance(item, str) or not item.strip() or len(item) > 256 for item in value):
            raise ValueError("featured entries must be non-empty file IDs under 257 characters")
        return value

    @field_validator("limits")
    @classmethod
    def clean_limits(cls, value):
        if value is not None:
            unknown = set(value) - set(LIMIT_KEYS)
            if unknown or any(isinstance(v, bool) or v < 0 or v > 1000 for v in value.values()):
                raise ValueError("limits must contain supported keys and values from 0 to 1000")
        return value


class BroadcastBody(BaseModel):
    subject: str = Field(min_length=1, max_length=150)
    body: str = Field(min_length=1, max_length=10000)
    image_id: int | None = Field(default=None, ge=1)
    file_id: str | None = Field(default=None, max_length=256)

    @field_validator("subject")
    @classmethod
    def clean_subject(cls, value):
        cleaned = value.strip()
        if not cleaned or any(ord(ch) < 32 for ch in cleaned):
            raise ValueError("subject must be one non-empty line")
        return cleaned

    @field_validator("body")
    @classmethod
    def clean_body(cls, value):
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("body must not be empty")
        return cleaned

    @field_validator("file_id")
    @classmethod
    def clean_file_id(cls, value):
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


@router.get("/whoami")
def whoami(actor: User = Depends(admin_access("owner", "editor", "viewer"))):
    return {"email": actor.email, "name": actor.name, "role": actor.role}


@router.get("/overview")
def overview(
    days: int = Query(14, ge=1, le=90),
    actor: User = Depends(admin_access("owner", "editor", "viewer")),
    db: Session = Depends(database.get_db),
):
    del actor
    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    end = today + timedelta(days=1)

    # Aggregate in SQL, not Python: the previous version selected every matching
    # ORM object for the window and bucketed them in a loop, so one page load
    # materialised the whole download table on a worker with 512MB and a
    # row-read bill on D1. SQLite/D1 has no date_trunc, so group on the date
    # string -- strftime on SQLite, to_char on Postgres.
    if db.bind.dialect.name == "sqlite":
        day_of = lambda col: func.strftime("%Y-%m-%d", col)  # noqa: E731
    else:
        day_of = lambda col: func.to_char(col, "YYYY-MM-DD")  # noqa: E731

    def _daily_counts(column, *criteria) -> dict[str, int]:
        rows = (
            db.query(day_of(column), func.count())
            .filter(column.isnot(None), *criteria)
            .group_by(day_of(column))
            .all()
        )
        return {str(day): int(count) for day, count in rows}

    signups_by_day = _daily_counts(User.created_at, User.created_at >= start, User.created_at < end)
    downloads_by_day = _daily_counts(
        DownloadLog.downloaded_at, DownloadLog.confirmed.is_(True),
        DownloadLog.downloaded_at >= start, DownloadLog.downloaded_at < end,
    )
    # A ticket that was never claimed: the student asked for the file but no byte
    # range was ever requested. This is the number to watch for the download
    # funnel -- it is what a 90-second client timeout used to produce in bulk.
    # Quota refusals (claim attempted, allowance already spent, row marked
    # at claim time) are NOT failures and are counted separately below.
    failed_by_day = _daily_counts(
        DownloadLog.downloaded_at, DownloadLog.confirmed.is_(False),
        DownloadLog.quota_refused.is_(False),
        DownloadLog.downloaded_at >= start, DownloadLog.downloaded_at < end,
    )
    quota_refused_by_day = _daily_counts(
        DownloadLog.downloaded_at, DownloadLog.confirmed.is_(False),
        DownloadLog.quota_refused.is_(True),
        DownloadLog.downloaded_at >= start, DownloadLog.downloaded_at < end,
    )
    daily = {}
    for offset in range(days):
        day = (start + timedelta(days=offset)).date().isoformat()
        daily[day] = {
            "date": day,
            "signups": signups_by_day.get(day, 0),
            "downloads": downloads_by_day.get(day, 0),
            "failed": failed_by_day.get(day, 0),
            # Honest name for the same number: unclaimed tickets, not proven
            # failures. "failed" stays for existing consumers.
            "unclaimed": failed_by_day.get(day, 0),
            "quota_refused": quota_refused_by_day.get(day, 0),
        }

    total_users = db.query(func.count(User.id)).scalar() or 0
    verified_users = db.query(func.count(User.id)).filter(User.is_verified.is_(True)).scalar() or 0
    new_today = db.query(func.count(User.id)).filter(User.created_at >= today, User.created_at < end).scalar() or 0
    total_downloads = db.query(func.count(DownloadLog.id)).filter(DownloadLog.confirmed.is_(True)).scalar() or 0
    today_key = today.date().isoformat()
    today_downloads = daily[today_key]["downloads"]
    today_failed = daily[today_key]["failed"]
    today_quota_refused = daily[today_key]["quota_refused"]

    # Top files: GROUP BY in SQL, LIMIT 10 -- no full-table materialisation.
    file_rows = db.query(
        DownloadLog.file_id, DownloadLog.file_name, DownloadLog.category, func.count(),
    ).filter(
        DownloadLog.confirmed.is_(True),
        DownloadLog.downloaded_at >= start, DownloadLog.downloaded_at < end,
    ).group_by(DownloadLog.file_id, DownloadLog.file_name, DownloadLog.category).all()
    file_counts: dict[tuple[str, str, str], int] = {}
    for file_id, name, category, count in file_rows:
        section = {"paper": "papers", "book": "books", "marking_keys": "marking-keys"}.get(category, category)
        key = (file_id, name, section)
        file_counts[key] = file_counts.get(key, 0) + int(count)
        # Only show top subjects when a trustworthy subject field is added;
        # filenames/folder labels are not parsed into invented categories.
    top_files = [
        {"id": file_id, "name": name, "section": section, "downloads": count}
        for (file_id, name, section), count in sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0][1].casefold()))[:10]
    ]
    # SUM() over the collapsed counter (legacy rows have count NULL).
    zero_rows = db.query(
        SearchLog.q,
        func.sum(func.coalesce(SearchLog.count, 1)).label("count"),
    ).filter(
        SearchLog.results == 0, SearchLog.at >= start, SearchLog.at < end,
    ).group_by(SearchLog.q).order_by(func.sum(func.coalesce(SearchLog.count, 1)).desc()).limit(10).all()
    return {
        "users": {"total": int(total_users), "verified": int(verified_users), "new_today": int(new_today)},
        "downloads": {"today": today_downloads, "total": int(total_downloads),
                      "failed_today": today_failed, "unclaimed_today": today_failed,
                      "quota_refused_today": today_quota_refused},
        "daily": list(daily.values()),
        "top_files": top_files,
        # No subject is stored in the production schema; omit rather than guess.
        "zero_result_searches": [{"q": q, "count": int(count)} for q, count in zero_rows],
    }


@router.get("/users")
def list_users(
    q: str = Query("", max_length=200),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    del actor
    query = db.query(User)
    if q.strip():
        needle = f"%{q.strip()}%"
        query = query.filter(or_(User.email.ilike(needle), User.name.ilike(needle)))
    total = query.count()
    users = query.order_by(User.created_at.desc(), User.id.desc()).offset(offset).limit(limit).all()
    ids = [user.id for user in users]
    counts = {}
    if ids:
        counts = dict(
            db.query(DownloadLog.user_id, func.count(DownloadLog.id))
            .filter(DownloadLog.user_id.in_(ids), DownloadLog.confirmed.is_(True))
            .group_by(DownloadLog.user_id).all()
        )
    result = [_user_out(db, user, int(counts.get(user.id, 0))) for user in users]
    return Response(
        content=json.dumps(result),
        media_type="application/json",
        headers={"X-Total-Count": str(total), "Cache-Control": "no-store"},
    )


@router.post("/users/{user_id}/suspend")
def suspend_user(
    user_id: int,
    payload: SuspendBody,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise APIError(404, "Account not found", "admin_user_missing")
    if target.id == actor.id and payload.suspended:
        raise APIError(409, "You cannot suspend your own active session", "self_suspend")
    action = "user.suspend" if payload.suspended else "user.restore"
    detail = {"reason": payload.reason}
    if payload.suspended:
        _keep_last_owner(db, target)  # fast, explicit error on engines with row locks
    update_sql = f"UPDATE users SET suspended = ? WHERE id = ? AND {_owner_guard('?')}"
    if database.IS_D1:
        changed = _d1_audited_batch(
            db, actor, action, str(target.id), detail,
            [(update_sql, (payload.suspended, target.id, payload.suspended))],
        )
        if not changed:
            raise APIError(409, "The last active owner cannot be suspended", "last_owner")
        target = db.query(User).filter(User.id == user_id).first()
        return _user_out(db, target)
    # SQLite/Postgres: run the same guarded statement through the ORM session so
    # the last-owner check and the write cannot be separated by another request.
    changed = db.execute(
        text(f"UPDATE users SET suspended = :suspended WHERE id = :id AND {_owner_guard(':guard')}"),
        {"suspended": payload.suspended, "id": target.id, "guard": payload.suspended},
    ).rowcount
    if not changed:
        db.rollback()
        raise APIError(409, "The last active owner cannot be suspended", "last_owner")
    _audit(db, actor, action, str(target.id), detail)
    db.commit()
    db.expire_all()
    target = db.query(User).filter(User.id == user_id).first()
    return _user_out(db, target)


@router.post("/users/{user_id}/reset-password")
def admin_reset_password(
    user_id: int,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None or not target.email or not target.is_verified:
        raise APIError(404, "Verified account not found", "admin_user_missing")
    code = _new_code()
    expires = datetime.now(timezone.utc) + timedelta(minutes=10)
    if database.IS_D1:
        changed = _d1_audited_batch(
            db, actor, "user.reset_password", str(target.id), {},
            [("UPDATE users SET reset_code = ?, reset_code_expires_at = ?, reset_attempts = 0 WHERE id = ?",
              (_hash_code(code), expires, target.id))],
        )
        if not changed:
            raise APIError(404, "Verified account not found", "admin_user_missing")
        db.expire_all()
    else:
        target.reset_code = _hash_code(code)
        target.reset_code_expires_at = expires
        target.reset_attempts = 0
        _audit(db, actor, "user.reset_password", str(target.id), {})
        db.commit()
    sent = deliver_reset_code(db, target.email, code)
    return {"sent": sent}


@router.patch("/users/{user_id}")
def change_role(
    user_id: int,
    payload: RoleBody,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise APIError(404, "Account not found", "admin_user_missing")
    if payload.role == "owner" and target.suspended:
        raise APIError(409, "Restore the account before assigning the owner role", "owner_account_suspended")
    if payload.role == "owner" and (not target.admin_totp_enabled or not target.admin_totp_secret):
        raise APIError(409, "Enroll the target account's authenticator with the owner bootstrap CLI before assigning owner", "owner_mfa_not_enrolled")
    if target.role == payload.role:
        return _user_out(db, target)
    if target.role == "owner" and payload.role != "owner":
        _keep_last_owner(db, target, deleting=True)
        if target.id == actor.id:
            raise APIError(409, "You cannot remove your own owner role", "self_role_change")
    old_role = target.role
    if database.IS_D1:
        changed = _d1_audited_batch(
            db, actor, "user.role", str(target.id), {"from": old_role, "to": payload.role},
            [("UPDATE users SET role = ? WHERE id = ? AND "
              "(role IS NULL OR role <> 'owner' OR ? = 'owner' OR "
              "(SELECT COUNT(*) FROM users WHERE role = 'owner' AND suspended = 0) > 1)",
              (payload.role, target.id, payload.role))],
        )
        if not changed:
            raise APIError(409, "The last active owner cannot lose the owner role", "last_owner")
        target = db.query(User).filter(User.id == user_id).first()
        return _user_out(db, target)
    # Same guarded UPDATE as the D1 branch. The "is this the last active owner?"
    # answer and the write must be one atomic step: two concurrent demotions
    # (two admin tabs, a double-fired request) otherwise both read two owners,
    # both pass, and the site is left with zero owners and no way in.
    changed = db.execute(
        text(
            "UPDATE users SET role = :role WHERE id = :id AND "
            "(role IS NULL OR role <> 'owner' OR :role = 'owner' OR "
            "(SELECT COUNT(*) FROM users WHERE role = 'owner' AND suspended = 0) > 1)"
        ),
        {"role": payload.role, "id": target.id},
    ).rowcount
    if not changed:
        db.rollback()
        raise APIError(409, "The last active owner cannot lose the owner role", "last_owner")
    _audit(db, actor, "user.role", str(target.id), {"from": old_role, "to": payload.role})
    db.commit()
    target = db.query(User).filter(User.id == user_id).first()
    return _user_out(db, target)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise APIError(404, "Account not found", "admin_user_missing")
    if target.id == actor.id:
        raise APIError(409, "You cannot delete your own active session", "self_delete")
    _keep_last_owner(db, target, deleting=True)
    target_email = target.email or ""
    delete_sql = f"DELETE FROM users WHERE id = ? AND {_owner_guard('?')}"
    if database.IS_D1:
        # Children before parent, under the same guard: the history delete
        # only matches while the owner guard would still let the user delete
        # through, so a refused delete (409) leaves the logs untouched, and
        # with foreign keys enforced the parent delete can never trip over
        # rows still pointing at it. The audit sits after the user delete
        # (audit_after=2) and records it only when it happened.
        changed = _d1_audited_batch(
            db, actor, "user.delete", str(target.id), {"email": target_email},
            [
                ("DELETE FROM download_logs WHERE user_id = ? AND EXISTS "
                 "(SELECT 1 FROM users WHERE id = ? AND " + _owner_guard("?") + ")",
                 (target.id, target.id, 1)),
                (delete_sql, (target.id, 1)),
            ],
            audit_after=2,
        )
        if not changed:
            raise APIError(409, "The last active owner cannot be deleted", "last_owner")
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    # Delete the history first, inside this transaction: with foreign keys
    # enforced the parent delete would fail outright while rows still point
    # at it, and if the guard refuses below the rollback restores the logs
    # untouched — a refused delete must not silently reset a quota.
    db.query(DownloadLog).filter(DownloadLog.user_id == target.id).delete(synchronize_session=False)
    changed = db.execute(
        text(f"DELETE FROM users WHERE id = :id AND {_owner_guard(':guard')}"),
        {"id": target.id, "guard": 1},
    ).rowcount
    if not changed:
        db.rollback()
        raise APIError(409, "The last active owner cannot be deleted", "last_owner")
    _audit(db, actor, "user.delete", str(target.id), {"email": target_email})
    # The row is already gone, deleted by SQL the session did not issue. Expunge
    # it, or a later flush tries to UPDATE/DELETE a row it thinks is persistent
    # and raises StaleDataError (a 500) after the delete actually succeeded.
    try:
        db.expunge(target)
    except Exception:  # already gone from the identity map
        pass
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _request_item(row: AdminRequest) -> dict:
    return {"id": row.id, "email": row.email, "section": row.section, "title": row.title,
            "note": row.note, "status": row.status, "created_at": _iso(row.created_at)}


def _report_item(row: AdminReport) -> dict:
    return {"id": row.id, "email": row.email, "file_id": row.file_id, "file_name": row.file_name,
            "reason": row.reason, "note": row.note, "status": row.status, "created_at": _iso(row.created_at)}


def _validate_featured_ids(ids: list[str]) -> None:
    if not ids:
        return
    try:
        available = set(library_index())
    except Exception as exc:
        raise APIError(503, "The library could not validate featured files", "admin_featured_validation_unavailable") from exc
    unknown = sorted(set(ids) - available)
    if unknown:
        raise APIError(422, "Featured items must be existing library file IDs", "admin_featured_file_missing")


@router.get("/requests")
def list_requests(
    status_filter: str = Query("open", alias="status", pattern="^(open|done|all)$"),
    limit: int = Query(50, ge=1, le=100),
    actor: User = Depends(admin_access("owner", "editor")),
    db: Session = Depends(database.get_db),
):
    del actor
    query = db.query(AdminRequest)
    if status_filter != "all":
        query = query.filter(AdminRequest.status == status_filter)
    return [_request_item(row) for row in query.order_by(AdminRequest.created_at.desc()).limit(limit).all()]


@router.patch("/requests/{request_id}")
def update_request(
    request_id: int,
    payload: StatusBody,
    actor: User = Depends(admin_access("owner", "editor")),
    db: Session = Depends(database.get_db),
):
    if payload.status != "done":
        raise APIError(422, "Request status must be done", "admin_status_invalid")
    row = db.query(AdminRequest).filter(AdminRequest.id == request_id).first()
    if row is None:
        raise APIError(404, "Request not found", "admin_request_missing")
    resolved_at = datetime.now(timezone.utc)
    if database.IS_D1:
        changed = _d1_audited_batch(
            db, actor, "request.done", str(row.id), {},
            [("UPDATE admin_requests SET status = 'done', resolved_at = ? WHERE id = ?", (resolved_at, row.id))],
        )
        if not changed:
            raise APIError(404, "Request not found", "admin_request_missing")
        row = db.query(AdminRequest).filter(AdminRequest.id == request_id).first()
        return _request_item(row)
    row.status = "done"
    row.resolved_at = resolved_at
    _audit(db, actor, "request.done", str(row.id), {})
    db.commit()
    return _request_item(row)


@router.get("/reports")
def list_reports(
    status_filter: str = Query("open", alias="status", pattern="^(open|resolved|all)$"),
    limit: int = Query(50, ge=1, le=100),
    actor: User = Depends(admin_access("owner", "editor")),
    db: Session = Depends(database.get_db),
):
    del actor
    query = db.query(AdminReport)
    if status_filter != "all":
        query = query.filter(AdminReport.status == status_filter)
    return [_report_item(row) for row in query.order_by(AdminReport.created_at.desc()).limit(limit).all()]


@router.patch("/reports/{report_id}")
def update_report(
    report_id: int,
    payload: StatusBody,
    actor: User = Depends(admin_access("owner", "editor")),
    db: Session = Depends(database.get_db),
):
    if payload.status != "resolved":
        raise APIError(422, "Report status must be resolved", "admin_status_invalid")
    row = db.query(AdminReport).filter(AdminReport.id == report_id).first()
    if row is None:
        raise APIError(404, "Report not found", "admin_report_missing")
    resolved_at = datetime.now(timezone.utc)
    if database.IS_D1:
        changed = _d1_audited_batch(
            db, actor, "report.resolved", str(row.id), {},
            [("UPDATE admin_reports SET status = 'resolved', resolved_at = ? WHERE id = ?", (resolved_at, row.id))],
        )
        if not changed:
            raise APIError(404, "Report not found", "admin_report_missing")
        row = db.query(AdminReport).filter(AdminReport.id == report_id).first()
        return _report_item(row)
    row.status = "resolved"
    row.resolved_at = resolved_at
    _audit(db, actor, "report.resolved", str(row.id), {})
    db.commit()
    return _report_item(row)


@router.get("/settings")
def read_settings(
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    del actor
    row = get_admin_settings(db)
    if row is None:
        announcement, maintenance, featured = "", False, []
    else:
        announcement, maintenance = row.announcement, bool(row.maintenance)
        try:
            featured = json.loads(row.featured_json or "[]")
        except ValueError:
            featured = []
    return {"announcement": announcement, "maintenance": maintenance,
            "featured": featured, "limits": effective_limits(db)}


@router.patch("/settings")
def update_settings(
    request: Request,
    payload: SettingsBody,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        return read_settings(actor, db)
    # Frozen handover contract (MUST #38): the one admin limiter, keyed on
    # the owner's account like the login limiter — ip_limit=0 because a
    # shared school NAT must never throttle the only person who can reopen
    # the site. Guarded by tests/test_shared_ip_auth_limits.py.
    limit_request(request, "admin", actor.email or "", limit=60, window=60, ip_limit=0)
    if "featured" in changes:
        _validate_featured_ids(changes["featured"] or [])
    row = get_admin_settings(db)
    if database.IS_D1:
        current_public = read_settings(actor, db)
        announcement = changes.get("announcement", current_public["announcement"])
        maintenance = changes.get("maintenance", current_public["maintenance"])
        featured = changes.get("featured", current_public["featured"])
        limits = dict(current_public["limits"])
        limits.update(changes.get("limits") or {})
        now = datetime.now(timezone.utc)
        # Only the columns this PATCH changed are written back. The upsert
        # used to rewrite the whole row from the snapshot read above, so two
        # overlapping PATCHes (announcement edit racing a maintenance flip)
        # silently undid each other; the INSERT side still carries the full
        # snapshot for the very first row, the conflict side is a diff.
        set_columns = ["updated_at=excluded.updated_at", "updated_by=excluded.updated_by"]
        if "announcement" in changes:
            set_columns.append("announcement=excluded.announcement")
        if "maintenance" in changes:
            set_columns.append("maintenance=excluded.maintenance")
        if "featured" in changes:
            set_columns.append("featured_json=excluded.featured_json")
        if "limits" in changes:
            set_columns.append("limits_json=excluded.limits_json")
        statement = (
            "INSERT INTO admin_site_settings "
            "(id, announcement, maintenance, featured_json, limits_json, updated_at, updated_by) "
            "VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
            + ", ".join(set_columns)
        )
        changed = _d1_audited_batch(
            db, actor, "settings.update", "site", {"fields": sorted(changes)},
            [(statement, (announcement, maintenance, json.dumps(featured, separators=(",", ":")),
                          json.dumps(limits, separators=(",", ":"), sort_keys=True), now, actor.id))],
        )
        if not changed:
            raise APIError(503, "Could not persist site settings", "admin_settings_unavailable")
        if "maintenance" in changes:
            # The flag must flip in this request, not up to a cache TTL later.
            bust_maintenance_cache()
        return read_settings(actor, db)
    if row is None:
        row = AdminSiteSettings(id=1)
        db.add(row)
    if "announcement" in changes:
        row.announcement = changes["announcement"] or ""
    if "maintenance" in changes:
        row.maintenance = bool(changes["maintenance"])
    if "featured" in changes:
        row.featured_json = json.dumps(changes["featured"] or [], separators=(",", ":"))
    if "limits" in changes:
        limits = effective_limits(db)
        limits.update(changes["limits"] or {})
        row.limits_json = json.dumps(limits, separators=(",", ":"), sort_keys=True)
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by = actor.id
    _audit(db, actor, "settings.update", "site", {"fields": sorted(changes)})
    db.commit()
    if "maintenance" in changes:
        # The flag must flip in this request, not up to a cache TTL later.
        bust_maintenance_cache()
    # Return the state the running quota code now reads from persistent DB.
    return read_settings(actor, db)



_BROADCAST_IMAGE_MAX_BYTES = 1_000_000
_BROADCAST_IMAGE_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def _image_signature_ok(content_type: str, data: bytes) -> bool:
    if content_type == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if content_type == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if content_type == "image/gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if content_type == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


@router.post("/broadcast-image")
async def upload_broadcast_image(
    file: UploadFile = File(...),
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    """Store an owner-uploaded announcement image (PNG/JPEG/GIF/WebP, <= 1 MB)."""
    data = await file.read(_BROADCAST_IMAGE_MAX_BYTES + 1)
    if len(data) > _BROADCAST_IMAGE_MAX_BYTES:
        raise APIError(413, "Image must be at most 1 MB", "image_too_large")
    content_type = (file.content_type or "").lower()
    if (
        not data
        or content_type not in _BROADCAST_IMAGE_TYPES
        or not _image_signature_ok(content_type, data)
    ):
        raise APIError(
            422,
            "Upload a PNG, JPEG, GIF or WebP image",
            "invalid_image",
        )
    filename = (
        (file.filename or "image").replace("\\", "/").rstrip("/").split("/")[-1]
        or "image"
    )[:255]
    row = BroadcastImage(
        filename=filename,
        content_type=content_type,
        size_bytes=len(data),
        data_b64=base64.b64encode(data).decode("ascii"),
        uploaded_by=actor.id,
    )
    db.add(row)
    db.flush()
    _audit(
        db,
        actor,
        "broadcast_image.upload",
        str(row.id),
        {"filename": filename, "size_bytes": len(data), "content_type": content_type},
    )
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "filename": row.filename,
        "content_type": row.content_type,
        "size_bytes": row.size_bytes,
    }


@router.get("/broadcast-image/{image_id}")
def get_broadcast_image(
    image_id: int,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    """Preview an uploaded announcement image in the owner page."""
    del actor
    row = db.query(BroadcastImage).filter_by(id=image_id).first()
    if row is None:
        raise APIError(404, "Image not found", "broadcast_image_missing")
    return Response(
        content=base64.b64decode(row.data_b64),
        media_type=row.content_type,
        headers={
            "Content-Disposition": f'inline; filename="{row.filename}"',
            "Cache-Control": "private, max-age=3600",
        },
    )


@router.post("/email-broadcast")
def broadcast_email(
    payload: BroadcastBody,
    idempotency_key: str = Header(default="", max_length=128),
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    """Owner announcement mail to every reachable user account.

    Recipients are all non-suspended accounts with an email address, except
    the sender. Sending stops at the shared daily Gmail ceiling; the counts
    in the response (and the audit log) make partial delivery visible
    instead of silent.

    With an Idempotency-Key header, a retry of the same request returns
    the stored counts (plus "deduplicated": true) instead of emailing
    everyone twice; the same key with a different payload is a 409.
    Keys are kept for a week. Sending itself stays synchronous -- the
    counts in the 200 response are final, there is no job to poll.
    """
    payload_hash = hashlib.sha256(
        json.dumps(
            {
                "subject": payload.subject,
                "body": payload.body,
                "image_id": payload.image_id,
                "file_id": payload.file_id,
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    if idempotency_key:
        seen = (
            db.query(BroadcastIdempotencyKey)
            .filter_by(actor_user_id=actor.id, key=idempotency_key)
            .first()
        )
        if seen is not None:
            if seen.payload_hash != payload_hash:
                raise APIError(
                    409,
                    "This Idempotency-Key was already used for a different broadcast",
                    "idempotency_conflict",
                )
            return {**json.loads(seen.result_json), "deduplicated": True}
    recipients = [
        row[0]
        for row in db.query(User.email)
        .filter(
            User.email.isnot(None),
            User.suspended.is_(False),
            User.id != actor.id,
        )
        .order_by(User.id)
        .all()
    ]
    image = None
    if payload.image_id is not None:
        row = db.query(BroadcastImage).filter_by(id=payload.image_id).first()
        if row is None:
            raise APIError(404, "Uploaded image not found", "broadcast_image_missing")
        image = (base64.b64decode(row.data_b64), row.filename, row.content_type)
    body = payload.body
    if payload.file_id:
        meta, section = _resolve_thumbnail_file(payload.file_id, None)
        if meta is None:
            raise APIError(404, "File not found in the library", "broadcast_file_missing")
        label = (section or "library").replace("-", " ").title()
        body = f"{body}\n\nNew in the library: {meta.get('name') or 'New file'} ({label})"
        if image is None and meta.get("mimeType") == "application/pdf":
            try:
                jpeg, _etag = get_thumbnail(payload.file_id, meta)
                image = (jpeg, "cover.jpg", "image/jpeg")
            except ThumbnailError:
                logger.warning(
                    "Announcement thumbnail unavailable for file %s",
                    payload.file_id,
                    exc_info=True,
                )
    sent, failed, deferred = send_broadcast(
        db, recipients, payload.subject, body, image
    )
    _audit(
        db,
        actor,
        "email.broadcast",
        "broadcast",
        {
            "subject": payload.subject,
            "image_id": payload.image_id,
            "file_id": payload.file_id,
            "recipients": len(recipients),
            "sent": sent,
            "failed": failed,
            "deferred": deferred,
        },
    )
    result = {
        "recipients": len(recipients),
        "sent": sent,
        "failed": failed,
        "deferred": deferred,
    }
    if idempotency_key:
        db.add(
            BroadcastIdempotencyKey(
                actor_user_id=actor.id,
                key=idempotency_key,
                payload_hash=payload_hash,
                result_json=json.dumps(result),
            )
        )
    try:
        db.commit()
    except IntegrityError:
        # A concurrent retry with the same key won the race; its counts
        # stand and this double-send's audit rolls back with the insert.
        db.rollback()
        seen = (
            db.query(BroadcastIdempotencyKey)
            .filter_by(actor_user_id=actor.id, key=idempotency_key)
            .first()
        )
        if seen is not None and seen.payload_hash == payload_hash:
            return {**json.loads(seen.result_json), "deduplicated": True}
        raise
    return result


@router.get("/audit")
def list_audit(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    del actor
    rows = db.query(AdminAuditLog).order_by(AdminAuditLog.at.desc(), AdminAuditLog.id.desc()).offset(offset).limit(limit).all()
    return [{"id": row.id, "at": _iso(row.at), "actor_email": row.actor_email,
             "action": row.action, "target": row.target, "detail": row.detail} for row in rows]


@router.get("/ops")
def operations(
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    del actor
    now = datetime.now(timezone.utc)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    recent = db.query(ApiErrorEvent.route, ApiErrorEvent.status, func.count(ApiErrorEvent.id).label("count"),
                      func.max(ApiErrorEvent.at).label("at")).filter(
        ApiErrorEvent.at >= now - timedelta(days=7),
    ).group_by(ApiErrorEvent.route, ApiErrorEvent.status).order_by(func.max(ApiErrorEvent.at).desc()).limit(50).all()
    errors_today = db.query(func.count(ApiErrorEvent.id)).filter(ApiErrorEvent.at >= day_start).scalar() or 0
    result = {
        "db": {"kind": "cloudflare-d1" if database.IS_D1 else database.engine.dialect.name},
        "errors": [{"at": _iso(row.at), "route": row.route, "status": row.status, "count": int(row.count)} for row in recent],
        "errors_today": int(errors_today),
    }
    # SQLite file size is directly measurable. For remote DBs we omit size
    # rather than report a guessed value or require a privileged server query.
    if database.engine.dialect.name == "sqlite" and not database.IS_D1:
        db_path = database.engine.url.database
        if db_path and db_path != ":memory:" and os.path.isfile(db_path):
            result["db"]["size_bytes"] = os.path.getsize(db_path)
    return result


# A cell is a formula only if a spreadsheet would evaluate it. `-chisoni` is a
# name, not a subtraction: prefixing it with an apostrophe silently corrupted
# exported data for exactly the students whose names start with a hyphen. The
# dangerous set is the one Excel/LibreOffice/Sheets actually act on: `=`, `+`,
# `@`, a leading tab/CR, and a minus sign that begins a *number*.
_FORMULA_PREFIXES = ("=", "+", "@", "\t", "\r", "\n")


def _csv_cell(value):
    if not isinstance(value, str):
        return value
    candidate = value.lstrip()
    if candidate.startswith(_FORMULA_PREFIXES):
        return "'" + value
    if candidate.startswith("-") and len(candidate) > 1:
        rest = candidate[1:]
        if rest[0].isdigit() or rest[0] in ".-+":
            return "'" + value
    return value


def _export_key() -> bytes:
    """The key that signs admin export links.

    Deliberately *not* DOWNLOAD_SIGNING_SECRET: that key also lives in the
    Cloudflare download Worker, so sharing it let the worker mint admin-export
    URLs (all user PII as CSV). Falls back to a key derived from JWT_SECRET_KEY,
    which the worker never sees, so an unconfigured deployment is still safe.
    """
    if settings.export_signing_secret:
        return settings.export_signing_secret.encode()
    return hmac.new(
        settings.jwt_secret_key.encode(), b"admin-export-signing-v1", hashlib.sha256
    ).digest()


def _export_sig(kind: str, exp: int, nonce: str) -> str:
    message = f"admin-export-v1:{kind}:{exp}:{nonce}".encode()
    return hmac.new(_export_key(), message, hashlib.sha256).hexdigest()


def _export_base_url(request: Request) -> str:
    """The public HTTPS origin for a link the admin's browser will follow.

    `request.base_url` is built from the Host header but its scheme comes from the
    ASGI scope, and uvicorn only applies X-Forwarded-Proto when the direct peer is
    listed in FORWARDED_ALLOW_IPS. Koyeb's mesh is not that localhost default, so
    behind it base_url is *http* — which put a signed link to a CSV full of user
    PII on the wire in cleartext. Prefer an explicitly configured origin; if the
    request did arrive over TLS, use it. Never emit http for this.
    """
    configured = (settings.public_base_url or "").strip().rstrip("/")
    if configured:
        if not configured.startswith("https://"):
            raise APIError(
                500,
                "PUBLIC_BASE_URL must be an https:// origin",
                "admin_export_base_unavailable",
            )
        return configured

    base = str(request.base_url).rstrip("/")
    if base.startswith("https://"):
        return base
    # Refuse rather than hand out a cleartext link to user data.
    logger.error("Admin export requested over a non-TLS scheme (%s); set PUBLIC_BASE_URL", base)
    raise APIError(
        503,
        "Export links require a configured HTTPS origin. Set PUBLIC_BASE_URL.",
        "admin_export_base_unavailable",
    )


@router.post("/export/{kind}")
def create_export(
    kind: Literal["users", "files"],
    request: Request,
    actor: User = Depends(admin_access("owner")),
    db: Session = Depends(database.get_db),
):
    _audit(db, actor, "export.create", kind, {})
    db.commit()
    exp = int(time.time()) + settings.export_link_ttl_seconds
    nonce = os.urandom(16).hex()
    sig = _export_sig(kind, exp, nonce)
    url = f"{_export_base_url(request)}/admin/export-download?kind={kind}&exp={exp}&nonce={nonce}&sig={sig}"
    return {"url": url, "expires_at": datetime.fromtimestamp(exp, timezone.utc).isoformat()}


@router.get("/export-download", name="admin_export_download")
def download_export(
    kind: Literal["users", "files"],
    exp: int,
    nonce: str,
    sig: str,
    db: Session = Depends(database.get_db),
):
    now = int(time.time())
    if (
        exp < now
        or exp > now + settings.export_link_ttl_seconds
        or len(nonce) != 32
        or not hmac.compare_digest(_export_sig(kind, exp, nonce), sig)
    ):
        raise APIError(403, "Export link is invalid or expired", "admin_export_invalid")
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    if kind == "users":
        writer.writerow(["id", "email", "name", "role", "suspended", "verified", "signup_method", "created_at", "last_active_at", "downloads"])
        counts = dict(db.query(DownloadLog.user_id, func.count(DownloadLog.id))
                      .filter(DownloadLog.confirmed.is_(True)).group_by(DownloadLog.user_id).all())
        users = db.query(User).order_by(User.id.asc()).yield_per(500)
        for user in users:
            writer.writerow([user.id, _csv_cell(user.email or ""), _csv_cell(user.name or ""),
                             user.role or "student", bool(user.suspended), bool(user.is_verified),
                             user.signup_method or "unknown", _iso(user.created_at) or "",
                             _iso(user.last_active_at) or "", int(counts.get(user.id, 0))])
    else:
        writer.writerow(["id", "name", "section", "category", "size_bytes"])
        files = {}
        for section in SECTIONS:
            try:
                for item in _list_section_files(section):
                    if item.get("mimeType") == "application/pdf":
                        files[item["id"]] = [_csv_cell(item["id"]), _csv_cell(item.get("name", "")),
                                             section, _csv_cell(item.get("category", "")), item.get("size", "")]
            except Exception:
                # The export never fabricates a partial row or hides source failure.
                raise APIError(502, "The library could not be reached for export", "admin_export_source_failed")
        writer.writerows(files.values())
    body = output.getvalue()
    return Response(content=body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="studymw-{kind}.csv"',
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
    })
