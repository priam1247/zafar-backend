import logging
import re
import threading
import time
import unicodedata
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

import drime_service
from auth import (
    get_current_user,
    make_claim_token,
    make_signed_download_url,
    read_claim_token as _read_claim_token,
)
from config import settings
from database import get_db
from errors import APIError
from models import DownloadLog, SearchLog, User
from routers.auth import _quota_out
from schemas import ClaimOut, DownloadUrlOut, FeaturedOut, HomeSummaryOut, PaperOut
from site_settings import category_limit, public_settings
import thumbnails
from thumbnails import (
    ThumbnailFetchError,
    ThumbnailRenderError,
    ThumbnailTooLargeError,
)

router = APIRouter(prefix="/drive", tags=["drive"])
logger = logging.getLogger(__name__)

# The dashboard sidebar's nav sections. ?section=<key> picks which
# section to list from Drime (folder-name mapping lives in drime_service).
SECTIONS = ("papers", "primary", "books", "notes", "marking-keys")

# Primary School is its own browse section but shares the established papers
# allowance; it does not create a second way to spend a new daily quota.
SECTION_QUOTA_CATEGORY = {
    "papers": "paper",
    "primary": "paper",
    "books": "book",
    "notes": "notes",
    "marking-keys": "marking_keys",
}

def _require_library():
    if not settings.drime_api_key and not settings.drime2_api_key:
        raise APIError(
            status_code=500,
            detail="The library is not configured.",
            code="library_unavailable",
        )


_LIBRARY_INDEX_TTL_SECONDS = 120
_library_index: dict[str, tuple[float, dict[str, dict]]] = {}
_library_index_lock = threading.Lock()


def library_index() -> dict[str, dict]:
    """One id -> item map for the whole library, rebuilt at most every 2 minutes.

    Validating a single file id used to walk all five sections on every
    request (intake reports, admin featured ids): five recursive listings
    to answer "does this file exist?". The per-section caches already
    make one walk cheap, but five of them per request is still five cache
    lookups and, on a cold cache, a full recursive Drime walk. Build the
    flat index once and share it; entries are only used for existence and
    display names.
    """
    now = time.monotonic()
    cached = _library_index.get("default")
    if cached is not None and now - cached[0] < _LIBRARY_INDEX_TTL_SECONDS:
        return cached[1]

    index: dict[str, dict] = {}
    errors: list[Exception] = []
    for section in SECTIONS:
        try:
            for item in _list_section_files(section):
                item_id = item.get("id")
                if item_id:
                    index[str(item_id)] = item
        except Exception as exc:  # noqa: BLE001 - reported by the caller if nothing loaded
            errors.append(exc)
    if not index and errors:
        raise errors[0]

    with _library_index_lock:
        _library_index["default"] = (now, index)
    return index


def _reset_library_index() -> None:
    """Drop the cached index (cheap; used after force-refreshes and by tests)."""
    with _library_index_lock:
        _library_index.clear()


def find_library_file(file_id: str) -> dict | None:
    """Look a file id up in the shared library index."""
    return library_index().get(str(file_id))


def _list_section_files(section: str, force_refresh: bool = False) -> list[dict]:
    """List the requested section from Drime, the only library source."""
    if force_refresh:
        _reset_library_index()
    if section not in SECTIONS:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")
    return drime_service.list_section_files(section, force_refresh)


@router.get("/health")
def drive_health(current_user: User = Depends(get_current_user)):
    """
    Library diagnosability: is Drime reachable, and are the section
    folders mapped? Requires login (like everything else) so this can't
    be used to probe the structure by an outsider.

    Top-level fields keep the shape existing consumers read (connected,
    sections_found/expected, missing_sections); `sources.drime` carries
    the fuller per-section counts. A section is "missing" when none of
    its configured folder names is present at the Drime root — a wrong
    root or folder-name mapping lists fine and resolves every section to
    nothing, which looks like an empty library unless it is named.
    """
    _require_library()
    drime = _drime_health()
    connected = drime.get("connected") is True
    if connected:
        present = {name.casefold() for name in drime.get("root_folders", [])}
        missing = []
        for section in SECTIONS:
            names = drime_service.section_folder_names(section)
            if section == "papers":
                names = names - drime_service.section_folder_names("primary")
            elif section == "marking-keys":
                names = names | drime_service.section_folder_names("papers")
            if not names & present:
                missing.append(section)
    else:
        missing = list(SECTIONS)
    return {
        "connected": connected,
        "top_level_items_count": drime.get("top_level_items_count", 0),
        "folders_count": drime.get("folders_count", 0),
        "sections_found": len(SECTIONS) - len(missing),
        "sections_expected": len(SECTIONS),
        "missing_sections": missing,
        "sources": {"drime": drime},
    }


def _drime_health() -> dict:
    """Drime probe for /drive/health: configured, reachable, counts per section.

    Every configured account is probed at its own root; the library is
    connected when at least one answers. Slots with no key are reported
    as unconfigured rather than omitted, so a missing account cannot
    masquerade as an empty shelf. Root folder names from all accounts
    are included on purpose: Drime sections are mapped by folder name,
    so seeing the actual root names is how a mis-mapped or messy Drime
    layout gets diagnosed. File ids/hashes and account keys are never
    included.
    """
    slots = drime_service._all_account_slots()
    accounts = [a for a in slots if a["api_key"]]
    if not accounts:
        return {
            "configured": False,
            "connected": None,
            "accounts": [
                {
                    "id": slot["id"],
                    "label": slot["label"],
                    "configured": False,
                    "connected": None,
                }
                for slot in slots
            ],
        }

    root_folders: set[str] = set()
    top_level_items_count = 0
    folders_count = 0
    account_status: list[dict] = []
    connected_any = False
    last_error: str | None = None
    for account in accounts:
        try:
            root_entries = drime_service._list_children(
                str(account["root_id"]), account["api_key"]
            )
        except Exception as exc:  # noqa: BLE001 -- health must report, not raise
            logger.warning("Drime health probe failed for %s: %s", account["id"], type(exc).__name__)
            last_error = type(exc).__name__
            account_status.append({
                "id": account["id"],
                "label": account["label"],
                "configured": True,
                "connected": False,
                "root_folders": [],
            })
            continue
        connected_any = True
        top_level_items_count += len(root_entries)
        account_folders = {
            str(entry.get("name") or "").strip()
            for entry in root_entries
            if drime_service._is_folder(entry) and str(entry.get("name") or "").strip()
        }
        account_status.append({
            "id": account["id"],
            "label": account["label"],
            "configured": True,
            "connected": True,
            "root_folders": sorted(account_folders),
        })
        folders_count += len(account_folders)
        root_folders |= account_folders

    # Report in slot order, naming unconfigured slots explicitly: an
    # account missing its key must be visible here, or "not configured"
    # and "configured but empty" are indistinguishable.
    by_id = {entry["id"]: entry for entry in account_status}
    accounts_report = [
        by_id[slot["id"]] if slot["api_key"] else {
            "id": slot["id"],
            "label": slot["label"],
            "configured": False,
            "connected": None,
        }
        for slot in slots
    ]

    if not connected_any:
        return {
            "configured": True,
            "connected": False,
            "error": last_error,
            "accounts": accounts_report,
        }

    counts: dict[str, int | None] = {}
    # Per-account counts are bucketed from the same merged listing (items
    # carry their owning account), so the probe never walks Drime twice.
    # A hash present in both accounts counts under the first account --
    # the same copy the library itself shows.
    per_account: dict[str, dict[str, int | None]] = {a["id"]: {} for a in accounts}
    for section in SECTIONS:
        try:
            items = _list_section_files(section)
        except Exception:  # noqa: BLE001 -- one bad section must not sink the probe
            counts[section] = None
            for account_counts in per_account.values():
                account_counts[section] = None
            continue
        counts[section] = len(items)
        for account in accounts:
            per_account[account["id"]][section] = sum(
                1 for item in items if item.get("drime_account") == account["id"]
            )
    for entry in accounts_report:
        if entry["connected"]:
            entry["sections"] = per_account.get(entry["id"], {})
    return {
        "configured": True,
        "connected": True,
        "top_level_items_count": top_level_items_count,
        "folders_count": folders_count,
        "root_folders": sorted(root_folders),
        "accounts": accounts_report,
        "counts_by_section": counts,
    }


# --- Library ordering -------------------------------------------------------
# The frontend (ShelfScreen) sorts what it has loaded, but pagination slices
# server-side, so ordering must also happen *here* — otherwise page 1 of a
# 1,000-file shelf is whatever order Drime happened to return, and a
# student paging through sees `1Bp DN-1Bp DN`-style hash names before the A-Z
# titles. This mirrors src/lib/utils.ts compareShelfTitles exactly: strip .pdf,
# treat "_" as a space, letters before digits/symbols, natural numeric order,
# case-insensitive.

_LEADING_LETTER = re.compile(r"^[A-Za-z]")
_NATURAL_PART = re.compile(r"(\d+)")


def _shelf_title(name: str) -> str:
    return re.sub(r"\.pdf$", "", str(name or ""), flags=re.IGNORECASE).replace("_", " ").strip()


def _title_parts(title: str) -> tuple:
    """Natural-sort key: text runs casefolded, digit runs compared as numbers."""
    return tuple(
        int(part) if part.isdigit() else part.casefold()
        for part in _NATURAL_PART.split(title)
    )


def _paper_sort_key(item: dict) -> tuple:
    title = _shelf_title(item.get("name"))
    # 0 = starts with a letter (A-Z first); 1 = digits/symbols/hashes last.
    bucket = 0 if _LEADING_LETTER.match(title) else 1
    return (bucket, _title_parts(title), str(item.get("id") or ""))


def _normalise_for_search(text: str) -> str:
    """Case/diacritic-insensitive search key: NFKD-fold accents away and
    collapse whitespace, so "biológia" finds "Biologia" and a mistyped
    dash or extra space doesn't hide an obvious match. Applied to both
    the query and the file name."""
    decomposed = unicodedata.normalize("NFKD", (text or "").casefold())
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.split())


def _sorted_papers(files: list[dict], sort: str) -> list[dict]:
    letters = [f for f in files if _paper_sort_key(f)[0] == 0]
    others = [f for f in files if _paper_sort_key(f)[0] != 0]
    if sort == "name-desc":
        # Letters still come first, Z -> A; hash/numeric names stay at the end.
        return (
            sorted(letters, key=_paper_sort_key, reverse=True)
            + sorted(others, key=_paper_sort_key, reverse=True)
        )
    if sort in {"size-desc", "size-asc"}:
        def _size(item):
            try:
                return int(item.get("size") or 0)
            except (TypeError, ValueError):
                return 0

        reverse = sort == "size-desc"
        return sorted(files, key=lambda f: (_size(f), _paper_sort_key(f)), reverse=reverse)
    return sorted(files, key=_paper_sort_key)


@router.get("/papers", response_model=list[PaperOut])
def list_papers(
    request: Request,
    response: Response,
    section: str = "papers",
    category: str | None = None,
    q: str | None = None,
    sort: str = Query("name-asc", pattern="^(name-asc|name-desc|size-desc|size-asc)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Lists PDFs for a section. Does NOT return a download URL — the
    frontend must call POST /drive/download/{file_id} when the user
    clicks download. That endpoint is what enforces the quota and
    returns a signed, short-lived URL (a permanent URL here would let
    the quota be bypassed by copying it from the network tab).

    ?category=<name> filters to files whose immediate parent folder name
    matches (case-insensitive). ?q=<text> filters by filename, case-
    insensitive substring match, applied server-side across the selected
    section. `limit`/`offset` support incremental pages; the default is 50.
    `X-Total-Count` reports the result count after filters and
    before pagination, for showing an accurate total while pages load lazily.
    """
    # Account-keyed only: the deployment has no trustworthy client IP (uvicorn
    # does not trust X-Forwarded-For from Koyeb's mesh), so an "IP" bucket is one
    # global bucket shared by every student. A 2000/min global ceiling let ~9
    # accounts throttle the whole school's listing; per-account keys make the
    # limit apply to the account that caused it.
    _require_library()
    try:
        files = _list_section_files(section)  # section-scoped, warm caches are fast
    except HTTPException:
        raise
    except Exception:
        logger.exception("Library listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")

    if category:
        cl = category.strip().lower()
        files = [f for f in files if (f.get("category") or "").strip().lower() == cl]
    if q:
        ql = _normalise_for_search(q)
        files = [f for f in files if ql in _normalise_for_search(f["name"])]
    # Shelves carry documents (PDF/Word/PowerPoint/Excel/text), not only
    # PDFs -- see drime_service.DOCUMENT_MIME_TYPES.
    doc_files = [f for f in files if drime_service.is_document_mime(f.get("mimeType"))]
    # Sort *before* slicing: offset/limit is meaningless on an unordered list,
    # and page boundaries would otherwise differ between requests as the
    # Drime cache refreshes.
    doc_files = _sorted_papers(doc_files, sort)
    total_count = len(doc_files)
    # Keep real, server-side zero-result search terms for the admin upload
    # queue. Store no account identity or token; the query is bounded. Only
    # zero-result terms: the privacy notice promises exactly that, and a
    # successful search teaches the upload queue nothing anyway.
    if q and q.strip() and total_count == 0:
        # One *insert* per request is fine; the write amplification was that the
        # same query was stored again on every poll. Search boxes fire per
        # keystroke (debounced 300ms client-side), so "bio" -> "biol" -> ... put
        # a dozen near-identical rows in the table per typed word, and D1's free
        # tier allows 100k writes/day. Keep the first sighting of a query and
        # bump a counter on repeats: distinct queries all survive, repeats cost
        # one cheap UPDATE, and the admin "zero-result searches" ranking still
        # sees real terms.
        query = q.strip()[:300]
        existing = (
            db.query(SearchLog)
            .filter(SearchLog.q == query, SearchLog.section == section, SearchLog.results == total_count)
            .order_by(SearchLog.id.desc())
            .first()
        )
        if existing is not None:
            now = datetime.now(timezone.utc)
            seen_at = existing.at
            if seen_at is not None and seen_at.tzinfo is None:
                seen_at = seen_at.replace(tzinfo=timezone.utc)
            if seen_at is not None and seen_at < now - timedelta(days=14):
                # The admin ranking sums `count` over a 14-day window keyed on
                # last-seen, so a lifetime counter bumped once today would
                # report a year's repeats as this fortnight's demand. A term
                # unseen longer than the window starts its count over.
                existing.count = 1
            else:
                existing.count = (existing.count or 1) + 1
            existing.at = now
        else:
            db.add(SearchLog(q=query, results=total_count, section=section, count=1))
        db.commit()
    response.headers["X-Total-Count"] = str(total_count)
    doc_files = doc_files[offset:offset + limit]
    return [
        PaperOut(
            id=f["id"],
            name=f["name"],
            category=f.get("category"),
            size_bytes=int(f["size"]) if f.get("size") else None,
        )
        for f in doc_files
    ]


@router.get("/categories", response_model=list[str])
def list_categories(
    request: Request,
    section: str = "papers",
    current_user: User = Depends(get_current_user),
):
    """Return the sorted immediate-parent folder names in a section."""
    _require_library()
    try:
        files = _list_section_files(section)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Library listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")
    return sorted(
        {
            f["category"].strip()
            for f in files
            if drime_service.is_document_mime(f.get("mimeType"))
            and isinstance(f.get("category"), str)
            and f["category"].strip()
        },
        key=str.casefold,
    )


@router.get("/summary", response_model=HomeSummaryOut)
def home_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    One call for the post-login landing page: real per-section PDF totals and
    the admin-curated featured items, resolved from the same warm section
    caches the shelf uses -- so the home can render instantly on entry without
    paging five sections or five searches client-side.

    `sections` carries the exact counts the shelf would show for the same
    section, so the number on a home card agrees with the shelf it links to.
    `featured` is the admin-configured featured list (set in /admin/settings,
    validated against the library), resolved in-process and capped at 8 in the
    same order the landing shows.

    A section whose source is unreachable is absent from `sections` and
    `featured` -- never reported as a misleading zero -- and only a library in
    which every section fails raises (502, matching /drive/papers).
    """
    del current_user
    _require_library()

    pdf_files: dict[str, list[dict]] = {}
    errors: list[Exception] = []
    for section in SECTIONS:
        try:
            files = _list_section_files(section)
            pdf_files[section] = [f for f in files if drime_service.is_document_mime(f.get("mimeType"))]
        except Exception as exc:  # noqa: BLE001 - the other sections still answer
            logger.warning("Library section %s unavailable for landing summary: %s", section, exc)
            errors.append(exc)

    if not pdf_files and errors:
        raise APIError(
            status_code=502,
            detail="The library could not be reached.",
            code="library_unreachable",
        )

    # Section order mirrors the landing's own resolution order, and ids are
    # first-wins, so a featured marking scheme found under both Past Papers and
    # Marking Keys reports the same section the frontend would have found.
    featured_ids = public_settings(db).get("featured") or []
    by_id: dict[str, tuple[dict, str]] = {}
    for section in ("books", "papers", "primary", "notes", "marking-keys"):
        for item in pdf_files.get(section, []):
            if str(item["id"]) not in by_id:  # first-wins, like the landing clamps
                by_id[str(item["id"])] = (item, section)
    featured: list[FeaturedOut] = []
    for file_id in featured_ids[:8]:
        hit = by_id.get(str(file_id))
        if hit is None:
            continue  # a featured id that no longer resolves is simply absent
        meta, section = hit
        featured.append(
            FeaturedOut(
                id=str(meta["id"]),
                name=meta["name"],
                section=section,
                category=meta.get("category"),
                size_bytes=int(meta["size"]) if meta.get("size") else None,
            )
        )

    return HomeSummaryOut(
        sections={section: len(files) for section, files in pdf_files.items()},
        featured=featured,
    )


def _resolve_thumbnail_file(file_id: str, section: str | None):
    """Find a thumbnail-eligible file, honouring the optional section scope.

    Returns (meta, section) or (None, None) when the id matches nothing. Any
    section whose source is unavailable is simply skipped -- unless the caller
    named that exact section, in which case the outage is a 502 rather than a
    misleading 404.
    """
    sections = [section] if section else list(SECTIONS)
    failures = 0
    for candidate in sections:
        try:
            files = _list_section_files(candidate)
        except APIError:
            if section:
                raise
            logger.warning("Thumbnail: section %s unavailable", candidate)
            failures += 1
            continue
        except Exception:
            if section:
                raise APIError(
                    status_code=502,
                    detail="The library could not be reached.",
                    code="library_unreachable",
                )
            logger.warning("Thumbnail: section %s unavailable", candidate)
            failures += 1
            continue
        for item in files:
            if str(item.get("id")) == file_id:
                return item, candidate
    if failures == len(sections):
        raise APIError(
            status_code=502,
            detail="The library could not be reached.",
            code="library_unreachable",
        )
    return None, None


@router.get("/thumbnail/{file_id}")
def get_thumbnail(
    file_id: str,
    request: Request,
    section: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
):
    """
    Authenticated, bounded first-page preview image for a library PDF.

    This is intentionally NOT a download path: it spends no allowance, issues
    no ticket and creates no DownloadLog row, and it is only ever served for
    files the caller may already see in the library. Real bytes only -- the
    image is rasterized from the actual PDF, never served as a download URL.

    Lives entirely in-process (one hour per-file cache); output is a JPEG of
    page 1 with dimensions and bytes capped.
    """
    del current_user
    if not file_id or len(file_id) > 256:
        raise APIError(status_code=400, detail="Invalid file id", code="invalid_file_id")
    if section is not None and section not in SECTIONS:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")
    _require_library()
    meta, _ = _resolve_thumbnail_file(file_id, section)
    if meta is None:
        raise APIError(status_code=404, detail="File not found", code="file_missing")
    if meta.get("mimeType") != "application/pdf":
        raise APIError(
            status_code=422,
            detail="Thumbnails are only available for PDF files",
            code="not_a_pdf",
        )

    try:
        jpeg, etag = thumbnails.get_thumbnail(file_id, meta)
    except ThumbnailTooLargeError:
        raise APIError(
            status_code=502,
            detail="This file is too large for a preview",
            code="file_too_large",
        )
    except ThumbnailFetchError:
        raise APIError(
            status_code=502,
            detail="The file could not be fetched. Please try again.",
            code="upstream_error",
        )
    except ThumbnailRenderError:
        raise APIError(
            status_code=502,
            detail="The file could not be previewed. Please try again.",
            code="thumbnail_generation_failed",
        )

    if_none_match = request.headers.get("if-none-match")
    headers = {
        "Cache-Control": "private, max-age=3600",
        "ETag": etag,
    }
    if if_none_match and if_none_match == etag:
        return Response(status_code=304, headers=headers)
    return Response(content=jpeg, media_type="image/jpeg", headers=headers)


@router.post("/download/{file_id}", response_model=DownloadUrlOut)
def get_download_url(
    file_id: str,
    request: Request,
    section: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    The ONLY way to get a download URL, and the ONE place a daily allowance is
    spent. Returns a signed, resumable URL plus the ticket id the browser quotes
    back in `X-Download-Ticket` when it actually starts downloading bytes.

    A ticket alone costs nothing: nothing is charged until the downloader asks
    for a byte range through the proxy (see claim_download_ticket below). That
    is deliberate — browsers open several speculative connections per download
    and silently give up on most of them, so charging at ticket time billed
    students for transfers that never happened. It also means a retry, a
    reconnect, or a resumed transfer costs the user nothing extra.
    """
    _require_library()
    quota_category = SECTION_QUOTA_CATEGORY.get(section)
    if quota_category is None:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")

    # Validate against the cached tree first, then refresh once in case a new
    # upload is hidden behind the tree TTL.
    try:
        files = _list_section_files(section)
        meta = next((f for f in files if f["id"] == file_id), None)
        if meta is None:
            files = _list_section_files(section, force_refresh=True)
            meta = next((f for f in files if f["id"] == file_id), None)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Library listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")
    if meta is None or not drime_service.is_document_mime(meta.get("mimeType")):
        # Not a shelved document (missing, or a non-document file that
        # happens to sit in the folder): minting refuses exactly like a
        # missing file, so downloads only ever serve shelved documents.
        raise APIError(status_code=404, detail="File not found in this section", code="file_missing")

    # A ticket is free: it only proves the file exists and the caller may ask
    # for it. The allowance is spent when bytes are actually requested
    # (claim_download_ticket), which is what makes retries and resumed transfers
    # cost a student nothing. But when the allowance is *already* spent the
    # claim can only refuse, so minting a link the browser then navigates to
    # blind just shows the student a raw JSON error page: refuse here, at
    # click time, with the same 429 the claim would have returned.
    user_id = current_user.id
    quota = _quota_out(db, user_id)
    left = {
        "paper": quota.papers_left,
        "book": quota.books_left,
        "notes": quota.notes_left,
        "marking_keys": quota.marking_keys_left,
    }[quota_category]
    if left <= 0:
        now = datetime.now(timezone.utc)
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        retry_after = max(1, int((midnight + timedelta(days=1) - now).total_seconds()))
        raise APIError(
            status_code=429,
            detail="Daily download limit reached",
            code="limit_reached",
            headers={"Retry-After": str(retry_after)},
        )
    download = DownloadLog(
        user_id=user_id,
        file_id=file_id,
        file_name=meta["name"],
        category=quota_category,
        confirmed=False,
    )
    db.add(download)
    db.commit()
    download_id = download.id

    raw_name = meta["name"]
    suffix = raw_name.rsplit(".", 1)[-1].casefold() if "." in raw_name else ""
    # Keep real document extensions (".docx" must not become ".docx.pdf");
    # extensionless Drime names are legacy PDFs and gain ".pdf" as before.
    name = raw_name if suffix in drime_service.DOCUMENT_EXTENSIONS else raw_name + ".pdf"
    return DownloadUrlOut(
        download_id=download_id,
        url=make_signed_download_url(
            meta.get("drime_hash") or str(meta.get("id") or file_id).removeprefix("drime~"),
            name,
            ticket=make_claim_token(download_id, user_id, quota_category),
        ),
        # Seconds until this link stops working. It is the resume window, so it
        # is intentionally long; the client uses it only as a timeout hint.
        expires_in=settings.download_link_ttl_seconds,
        quota=quota,
    )


@router.post("/claim/{download_token}", response_model=ClaimOut)
def claim_download_ticket(
    download_token: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Spend one allowance unit for a download that is actually starting.

    Called by the download proxy (not the browser) the first time a byte range
    is requested for a ticket, so the cost is charged exactly once per file per
    day no matter how many connections, retries or resumed ranges follow.

    Unauthenticated by cookie: the token is an HMAC over (ticket, user, expiry)
    minted by /drive/download, so holding it *is* the authorisation, and it
    authorises nothing except this one claim. Idempotent — claiming the same
    ticket again returns 200 with the same ticket id.
    """
    payload = _read_claim_token(download_token)
    if payload is None:
        raise APIError(status_code=403, detail="Invalid download token", code="claim_invalid")
    download_id, user_id, ticket_category = payload

    log = db.query(DownloadLog).filter(DownloadLog.id == download_id).first()
    if log is None or log.user_id != user_id:
        raise APIError(status_code=403, detail="Invalid download token", code="claim_invalid")

    # Already paid for: retries and resumed ranges cost nothing.
    if log.confirmed:
        return ClaimOut(download_id=download_id, charged=False, quota=None)

    quota_category = log.category or ticket_category
    limit = category_limit(db, quota_category)
    now = datetime.now(timezone.utc)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    db.commit()

    # Conditional charge: mark this ticket confirmed only while today's
    # confirmed count for its shelf is still below the allowance. One statement,
    # so two parallel range requests cannot both fill the last slot. As with the
    # old reservation, `RETURNING id` decides the outcome -- never rowcount.
    #
    # `downloaded_at` is stamped with the *claim* time, not left at the ticket's
    # mint time. A ticket is a 24-hour resume handle, so it can be minted before
    # midnight and claimed after; if the row kept its mint-time date, that claim
    # would spend today's allowance without ever being counted against it (a
    # handful of backdated tickets bypassed the daily limit entirely). The
    # download starts now, so "today" must mean the day of the claim.
    charged = db.execute(
        text(
            """
            UPDATE download_logs
            SET confirmed = TRUE, downloaded_at = :now
            WHERE id = :did
              AND confirmed = FALSE
              AND (
                SELECT COUNT(*) FROM download_logs
                WHERE user_id = :uid AND category = :cat
                  AND downloaded_at >= :midnight
                  AND confirmed = TRUE
              ) < :limit
            RETURNING id
            """
        ),
        {
            "did": download_id,
            "uid": user_id,
            "cat": quota_category,
            "midnight": midnight,
            "now": now,
            "limit": limit,
        },
    ).scalar_one_or_none()

    if charged is None:
        # Either another request already confirmed it, or the allowance is gone.
        db.commit()
        fresh = db.query(DownloadLog).filter(DownloadLog.id == download_id).first()
        if fresh is not None and fresh.confirmed:
            return ClaimOut(download_id=download_id, charged=False, quota=None)
        if fresh is not None:
            # Classify honestly: this transfer was refused by the quota,
            # not lost. The overview counts it under quota_refused, never
            # under failed (see routers/admin.py overview).
            fresh.quota_refused = True
            db.commit()
        tomorrow = midnight + timedelta(days=1)
        retry_after = max(1, int((tomorrow - now).total_seconds()))
        raise APIError(
            status_code=429,
            detail="Daily download limit reached",
            code="limit_reached",
            headers={"Retry-After": str(retry_after)},
        )

    db.commit()
    return ClaimOut(download_id=download_id, charged=True, quota=_quota_out(db, user_id))


@router.post("/confirm/{download_id}")
def confirm_download(
    download_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Deprecated no-op, kept so existing clients do not error.

    The frontend used to call this to "confirm" a download and spend a quota
    unit. That made the browser the authority on what it had received, which is
    both spof and bypass: any client could confirm a ticket it never downloaded.
    The only place an allowance is now spent is POST /drive/claim, called by the
    download proxy when bytes actually start moving.

    Returns the current confirmation state instead of changing it. Safe to call
    any number of times.
    """
    log = (
        db.query(DownloadLog)
        .filter(DownloadLog.id == download_id, DownloadLog.user_id == current_user.id)
        .first()
    )
    if log is None:
        raise APIError(status_code=404, detail="Download not found", code="file_missing")
    return {"status": "confirmed" if log.confirmed else "pending"}
