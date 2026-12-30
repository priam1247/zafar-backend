import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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
from drive_service import find_child_folder, list_children, list_files_recursive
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

# Matches the real "Zafar Materials (Sorted)" top-level layout and the
# dashboard sidebar's nav sections. ?section=<key> picks which subtree
# to list.
SECTION_FOLDERS = {
    "papers": "Past Papers",
    "primary": "Primary",
    "books": "Books",
    "notes": "Notes",
    "marking-keys": "Marking Keys",
}

# Primary School is its own browse section but shares the established papers
# allowance; it does not create a second way to spend a new daily quota.
SECTION_QUOTA_CATEGORY = {
    "papers": "paper",
    "primary": "paper",
    "books": "book",
    "notes": "notes",
    "marking-keys": "marking_keys",
}

# section -> (resolved_at, folder_id). Uses the same TTL as the Drive tree.
_section_id_cache: dict[str, tuple[float, str]] = {}
_section_lock = threading.Lock()


def _section_folder_id(section: str) -> str:
    folder_name = SECTION_FOLDERS.get(section)
    if folder_name is None:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")

    hit = _section_id_cache.get(section)
    if hit and time.time() - hit[0] < settings.drive_cache_ttl_seconds:
        return hit[1]

    with _section_lock:
        hit = _section_id_cache.get(section)
        if hit and time.time() - hit[0] < settings.drive_cache_ttl_seconds:
            return hit[1]
        folder_id = find_child_folder(settings.drive_root_folder_id, folder_name)
        if folder_id is None:
            raise APIError(
                status_code=404,
                detail="The requested library section is unavailable.",
                code="section_unknown",
            )
        _section_id_cache[section] = (time.time(), folder_id)
        return folder_id


def _require_root():
    if not settings.drive_root_folder_id and not settings.drime_api_key:
        raise APIError(
            status_code=500,
            detail="The library is not configured.",
            code="library_unavailable",
        )


# Folder names that mark a marking key, in Drive as well as Drime. Matched
# against the file's own folder name: "Biology 2023 Marking Scheme" and
# "Mark Scheme" both count.
_MARKING_NAME = re.compile(
    r"\bmark(?:ing)?\s*(?:keys?|schemes?)\b|\bmark\s*schemes?\b", re.IGNORECASE
)


def _optional_section_folder_id(section: str) -> tuple[str | None, Exception | None]:
    """Resolve a section folder, tolerating its absence.

    Goes through _section_folder_id so the caching and the error contract stay in
    one place. Returns (id or None, the error to re-raise if nothing resolves).
    """
    try:
        return _section_folder_id(section), None
    except APIError as exc:
        return None, exc


def _list_google_section_files(section: str, force_refresh: bool) -> list[dict]:
    if not settings.drive_root_folder_id:
        return []

    if section == "marking-keys":
        # Drive stores marking schemes two ways, and both are real:
        #   troy website / Marking Keys / Biology 2023.pdf        (own folder)
        #   troy website / Past Papers / MANEB / Biology 2023 /
        #                                  Biology 2023 Marking Scheme.pdf
        # Looking only in a folder named "Marking Keys" silently reported an
        # empty section while the papers next to those schemes listed fine --
        # Drime already searched both places, so the two sources disagreed.
        found: list[dict] = []
        seen_ids: set[str] = set()
        seen_folders: set[str] = set()
        first_error: Exception | None = None

        own_folder, own_error = _optional_section_folder_id("marking-keys")
        if own_folder:
            seen_folders.add(own_folder)
            for item in list_files_recursive(own_folder, force_refresh=force_refresh):
                if item["id"] not in seen_ids:
                    seen_ids.add(item["id"])
                    found.append(item)
        else:
            first_error = own_error

        papers_folder, _ = _optional_section_folder_id("papers")
        if papers_folder and papers_folder not in seen_folders:
            # Reuse the cached papers walk: no extra Drive traffic. This is a
            # best-effort extra source, not the section's contract, so a
            # failure in one subfolder must not hide the own-folder results.
            try:
                for item in list_files_recursive(papers_folder, force_refresh=force_refresh):
                    if item["id"] in seen_ids:
                        continue
                    # Either the folder it sits in ("Mark Schemes/") or its own
                    # filename ("Biology 2023 Marking Scheme.pdf") can mark it as a
                    # scheme. Drive libraries use both, often in the same tree.
                    label = f"{item.get('category') or ''} {item.get('name') or ''}"
                    if _MARKING_NAME.search(label):
                        seen_ids.add(item["id"])
                        found.append(item)
            except Exception as exc:  # noqa: BLE001 - keep own-folder results
                logger.warning("Marking-keys papers scan failed; own-folder results kept: %s", exc)

        if not own_folder and not papers_folder:
            if settings.drime_api_key:
                # A Drime-only library: Google legitimately has no such folder.
                return []
            assert first_error is not None
            raise first_error
        # The section's own folder did not resolve. Past Papers is reachable,
        # but the scan only matches files explicitly named like schemes -- the
        # real subfolders (Marking Keys/MK MSCE Mock, MK JCE, ...) never reach
        # the scan because they live inside the folder that failed to resolve.
        # Returning an empty list here would surface a misconfigured section as
        # "No marking keys" on the shelf; fail loudly instead, so the error is
        # visible. In a dual-source deployment the other source is settled
        # independently (never by this branch), so its files still show.
        # A partially resolved section -- own folder missing but the scan
        # matched schemes -- is returned as-is: a degraded answer that is
        # honest about what it found.
        if not own_folder and not found:
            assert first_error is not None
            raise first_error
        return found

    try:
        folder_id = _section_folder_id(section)
    except APIError as exc:
        # A section may exist only in Drime while Google Drive remains
        # configured for the other sections.
        if exc.code == "section_unknown" and settings.drime_api_key:
            return []
        raise
    return list_files_recursive(folder_id, force_refresh=force_refresh)


def _settle(future, source: str) -> tuple[list[dict], Exception | None]:
    """Return (files, error) for one library source without letting it escape."""
    try:
        return future.result(), None
    except Exception as exc:  # noqa: BLE001 — deliberately contained per source
        # First line only, capped: upstream errors embed whole response bodies,
        # and a down source would otherwise spam multi-line JSON per request.
        detail = str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__
        logger.warning("Library source %s failed; returning the other source only: %s", source, detail)
        return [], exc


_LIBRARY_INDEX_TTL_SECONDS = 120
_library_index: dict[str, tuple[float, dict[str, dict]]] = {}
_library_index_lock = threading.Lock()


def library_index() -> dict[str, dict]:
    """One id -> item map for the whole library, rebuilt at most every 2 minutes.

    Validating a single file id used to walk all five sections across both
    sources on every request (intake reports, admin featured ids): 10 recursive
    listings to answer "does this file exist?". The per-section caches already
    make one walk cheap, but ten of them per request is still ten cache lookups
    and, on a cold cache, two full recursive Drive walks. Build the flat index
    once and share it; entries are only used for existence and display names.
    """
    now = time.monotonic()
    cached = _library_index.get("default")
    if cached is not None and now - cached[0] < _LIBRARY_INDEX_TTL_SECONDS:
        return cached[1]

    index: dict[str, dict] = {}
    errors: list[Exception] = []
    for section in SECTION_FOLDERS:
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
    """List the requested section from each enabled source concurrently."""
    if force_refresh:
        _reset_library_index()
    if section not in SECTION_FOLDERS:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")

    # The source adapters maintain independent section-scoped caches. On a
    # cold cache, parallel requests make first-page latency the slower source's
    # latency rather than the sum of Google and Drime latency.
    if settings.drive_root_folder_id and settings.drime_api_key:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="library-source") as pool:
            google_future = pool.submit(_list_google_section_files, section, force_refresh)
            drime_future = pool.submit(drime_service.list_section_files, section, force_refresh)
            # Each source is independent, so one failing must not empty the
            # library. Drime is the optional second source: when it has a bad day
            # (429/5xx are mapped to RuntimeError in drime_service), Google's
            # results are still perfectly good. Before this, `google + drime`
            # raised and every section answered 502 for every user.
            google_files, google_error = _settle(google_future, "Google Drive")
            drime_files, drime_error = _settle(drime_future, "Drime")
            if google_error and drime_error:
                # Nothing usable from either source: this is a genuine outage.
                raise google_error
            return google_files + drime_files

    if settings.drive_root_folder_id:
        return _list_google_section_files(section, force_refresh)
    if settings.drime_api_key:
        return drime_service.list_section_files(section, force_refresh)
    return []


@router.get("/health")
def drive_health(current_user: User = Depends(get_current_user)):
    """
    Per-source library diagnosability: is Google Drive reachable, is Drime
    reachable, and how much does each hold? Requires login (like everything
    else) so this can't be used to probe the structure by an outsider.

    The top-level fields keep describing Google Drive (existing consumers);
    the "sources" breakdown is the part to read when a download fails --
    one source being down no longer hides behind the other source's files
    in the merged listing, and neither outage turns this endpoint into a
    bare 502.
    """
    _require_root()
    google = {
        "connected": False,
        "top_level_items_count": 0,
        "folders_count": 0,
        "sections_found": 0,
        "sections_expected": len(SECTION_FOLDERS),
        "missing_sections": list(SECTION_FOLDERS.values()),
    }
    try:
        children = list_children(settings.drive_root_folder_id)
    except Exception:
        logger.exception("Drive listing failed")
    else:
        folders = sum(1 for child in children if child.get("mimeType") == "application/vnd.google-apps.folder")
        # Name *which* expected sections are missing, not just how many folders exist.
        # Changing DRIVE_ROOT_FOLDER_ID used to fail silently: a wrong or unshared root
        # lists fine and then every section resolves to nothing, which looks like an
        # empty library rather than a misconfiguration. Names only, never IDs.
        present_names = {
            str(child.get("name") or "").strip().casefold()
            for child in children
            if child.get("mimeType") == "application/vnd.google-apps.folder"
        }
        missing = [
            folder_name for folder_name in SECTION_FOLDERS.values()
            if folder_name.strip().casefold() not in present_names
        ]
        google.update(
            connected=True,
            top_level_items_count=len(children),
            folders_count=folders,
            sections_found=len(SECTION_FOLDERS) - len(missing),
            missing_sections=missing,
        )
    return {
        "connected": google["connected"],
        "top_level_items_count": google["top_level_items_count"],
        "folders_count": google["folders_count"],
        "sections_found": google["sections_found"],
        "sections_expected": google["sections_expected"],
        "missing_sections": google["missing_sections"],
        "sources": {"google": google, "drime": _drime_health()},
    }


def _drime_health() -> dict:
    """Drime half of /drive/health: configured, reachable, files per section.

    Root folder names are included on purpose: Drime sections are mapped by
    folder name, so seeing the actual root names is how a mis-mapped or
    messy Drime layout gets diagnosed. File ids/hashes are never included.
    """
    if not settings.drime_api_key:
        return {"configured": False, "connected": None}
    try:
        root_entries = drime_service._list_children(str(settings.drime_root_folder_id))
    except Exception as exc:  # noqa: BLE001 -- health must report, not raise
        logger.warning("Drime health probe failed: %s", type(exc).__name__)
        return {"configured": True, "connected": False, "error": type(exc).__name__}
    folders = sorted(
        {
            str(entry.get("name") or "").strip()
            for entry in root_entries
            if drime_service._is_folder(entry) and str(entry.get("name") or "").strip()
        }
    )
    counts: dict[str, int | None] = {}
    for section in SECTION_FOLDERS:
        try:
            counts[section] = len(drime_service.list_section_files(section))
        except Exception:  # noqa: BLE001 -- one bad section must not sink the probe
            counts[section] = None
    return {
        "configured": True,
        "connected": True,
        "root_folders": folders,
        "counts_by_section": counts,
    }


# --- Library ordering -------------------------------------------------------
# The frontend (ShelfScreen) sorts what it has loaded, but pagination slices
# server-side, so ordering must also happen *here* — otherwise page 1 of a
# 1,000-file shelf is whatever order Drive and Drime happened to return, and a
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
    source: str | None = Query(None, pattern="^(google|drime)$"),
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
    `X-Total-Count` reports the combined-source result count after filters and
    before pagination, for showing an accurate total while pages load lazily.
    `?source=google|drime` restricts the listing to one library source.
    """
    # Account-keyed only: the deployment has no trustworthy client IP (uvicorn
    # does not trust X-Forwarded-For from Koyeb's mesh), so an "IP" bucket is one
    # global bucket shared by every student. A 2000/min global ceiling let ~9
    # accounts throttle the whole school's listing; per-account keys make the
    # limit apply to the account that caused it.
    _require_root()
    try:
        files = _list_section_files(section)  # section-scoped, warm caches are fast
    except HTTPException:
        raise
    except Exception:
        logger.exception("Drive listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="drive_unreachable")

    if category:
        cl = category.strip().lower()
        files = [f for f in files if (f.get("category") or "").strip().lower() == cl]
    if q:
        ql = q.strip().lower()
        files = [f for f in files if ql in f["name"].lower()]
    if source:
        # Split view by library source: google = Worker/Drive files,
        # drime = panel/Drime files. Absent files carry no source tag and
        # are Google by definition (drive_service never tags its entries).
        files = [f for f in files if (f.get("source") or "google") == source]

    pdf_files = [f for f in files if f.get("mimeType") == "application/pdf"]
    # Sort *before* slicing: offset/limit is meaningless on an unordered list,
    # and page boundaries would otherwise differ between requests as the Drive
    # and Drime caches refresh independently.
    pdf_files = _sorted_papers(pdf_files, sort)
    total_count = len(pdf_files)
    # Keep real, server-side zero-result search terms for the admin upload
    # queue. Store no account identity or token; the query is bounded.
    if q and q.strip():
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
            existing.count = (existing.count or 1) + 1
            existing.at = datetime.now(timezone.utc)
        else:
            db.add(SearchLog(q=query, results=total_count, section=section, count=1))
        db.commit()
    response.headers["X-Total-Count"] = str(total_count)
    pdf_files = pdf_files[offset:offset + limit]
    return [
        PaperOut(
            id=f["id"],
            name=f["name"],
            category=f.get("category"),
            size_bytes=int(f["size"]) if f.get("size") else None,
        )
        for f in pdf_files
    ]


@router.get("/categories", response_model=list[str])
def list_categories(
    request: Request,
    section: str = "papers",
    current_user: User = Depends(get_current_user),
):
    """Return the sorted immediate-parent folder names in a section."""
    _require_root()
    try:
        files = _list_section_files(section)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Drive listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="drive_unreachable")
    return sorted(
        {
            f["category"].strip()
            for f in files
            if f.get("mimeType") == "application/pdf"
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
    _require_root()

    pdf_files: dict[str, list[dict]] = {}
    errors: list[Exception] = []
    for section in SECTION_FOLDERS:
        try:
            files = _list_section_files(section)
            pdf_files[section] = [f for f in files if f.get("mimeType") == "application/pdf"]
        except Exception as exc:  # noqa: BLE001 - the other sections still answer
            logger.warning("Library section %s unavailable for landing summary: %s", section, exc)
            errors.append(exc)

    if not pdf_files and errors:
        raise APIError(
            status_code=502,
            detail="The library could not be reached.",
            code="drive_unreachable",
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
    sections = [section] if section else list(SECTION_FOLDERS)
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
                    code="drive_unreachable",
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
            code="drive_unreachable",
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
    image is rasterized from the actual PDF, never served as a Drive URL.

    Lives entirely in-process (one hour per-file cache); output is a JPEG of
    page 1 with dimensions and bytes capped.
    """
    del current_user
    if not file_id or len(file_id) > 256:
        raise APIError(status_code=400, detail="Invalid file id", code="invalid_file_id")
    if section is not None and section not in SECTION_FOLDERS:
        raise APIError(status_code=400, detail=f"Unknown section '{section}'", code="section_unknown")
    _require_root()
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
    _require_root()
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
        logger.exception("Drive listing failed")
        raise APIError(status_code=502, detail="The library could not be reached.", code="drive_unreachable")
    if meta is None:
        raise APIError(status_code=404, detail="File not found in this section", code="file_missing")

    # A ticket is free: it only proves the file exists and the caller may ask
    # for it. The allowance is spent when bytes are actually requested
    # (claim_download_ticket), which is what makes retries and resumed transfers
    # cost a student nothing.
    user_id = current_user.id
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

    name = meta["name"] if meta["name"].lower().endswith(".pdf") else meta["name"] + ".pdf"
    return DownloadUrlOut(
        download_id=download_id,
        url=make_signed_download_url(
            meta.get("drime_hash", file_id),
            name,
            source=meta.get("source", "google"),
            ticket=make_claim_token(download_id, user_id, quota_category),
        ),
        # Seconds until this link stops working. It is the resume window, so it
        # is intentionally long; the client uses it only as a timeout hint.
        expires_in=settings.download_link_ttl_seconds,
        quota=_quota_out(db, user_id),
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
