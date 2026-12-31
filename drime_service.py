"""Read-only adapter for the Drime Cloud API used by the library.

The API contract here follows the working Drime client flow: Bearer API key,
GET /drive/file-entries with folderId/perPage/page/workspaceId, and file hashes
for downloads through the signed download Worker. The API key is never sent to
browser clients.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import logging
import mimetypes
import re
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import requests

from config import settings

logger = logging.getLogger(__name__)
_PAGE_SIZE = 100
_FOLDER_MIME = "application/vnd.google-apps.folder"
_MARKING_PATH = re.compile(r"\bmark(?:ing)?\s*(?:keys?|schemes?)\b|\bmark\s*schemes?\b", re.I)

# (account id, root id, section) -> (cached timestamp, that account's files).
_cache: dict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = {}
_cache_lock = threading.Lock()


_SECTION_NAME_SUFFIXES = {
    "papers": "papers_folder_names",
    "primary": "primary_folder_names",
    "books": "books_folder_names",
    "notes": "notes_folder_names",
    "marking-keys": "marking_keys_folder_names",
}


def _all_account_slots() -> list[dict[str, Any]]:
    """Both Drime account slots, whether or not a key is configured.

    The library spans two Drime accounts: ``drime`` is the "troy website"
    account and ``drime2`` is "secondary school BOOKS" (the longer-running
    one the panel downloader fetches from). Listing and fetching use only
    the configured accounts (_accounts), but health reporting and the boot
    log need to *name* a slot whose key is missing -- an account with no
    key is silently absent from every listing, which looks exactly like
    an account whose shelf happens to be empty.
    """
    return [
        {
            "id": "drime",
            "label": "troy website",
            "prefix": "drime",
            "api_key": settings.drime_api_key,
            "root_id": str(settings.drime_root_folder_id),
        },
        {
            "id": "drime2",
            "label": "secondary school BOOKS",
            "prefix": "drime2",
            "api_key": settings.drime2_api_key,
            "root_id": str(settings.drime2_root_folder_id),
        },
    ]


def _accounts() -> list[dict[str, Any]]:
    """The configured Drime accounts, primary first.

    The second account joins only when its key is set, so a deployment
    with one account behaves exactly as before.
    """
    slots = _all_account_slots()
    return [slots[0]] + ([slots[1]] if slots[1]["api_key"] else [])


def _folder_names(section: str, account: dict[str, Any] | None = None) -> set[str]:
    suffix = _SECTION_NAME_SUFFIXES.get(section)
    if suffix is None:
        return set()
    prefix = (account or {}).get("prefix", "drime")
    raw = getattr(settings, f"{prefix}_{suffix}", "") or ""
    return {
        name.strip().casefold()
        for name in raw.split(",")
        if name.strip()
    }


def section_folder_names(section: str) -> set[str]:
    """Mapped folder names for a section across every configured account."""
    names: set[str] = set()
    for account in _accounts():
        names |= _folder_names(section, account)
    return names


def _entry_list(payload: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Normalize common Laravel-style Drime list response envelopes."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)], {}
    if not isinstance(payload, dict):
        raise RuntimeError("Drime API returned an unexpected listing response")

    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    data = payload.get("data", payload.get("entries", payload.get("files", [])))
    if isinstance(data, dict):
        meta = data.get("meta", meta) if isinstance(data.get("meta", meta), dict) else meta
        data = data.get("data", data.get("entries", data.get("files", [])))
    if not isinstance(data, list):
        raise RuntimeError("Drime API response did not contain a file list")
    return [row for row in data if isinstance(row, dict)], meta


def _api_base_url() -> str:
    parsed = urlsplit(settings.drime_api_url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "app.drime.cloud"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.port not in (None, 443)
    ):
        raise RuntimeError("Drime API URL must use the official HTTPS endpoint")
    return settings.drime_api_url.rstrip("/")


def _entry_key(entry: dict[str, Any]) -> str | None:
    """Stable identity for dedupe across listing pages and passes."""
    for field in ("id", "hash", "file_hash", "download_hash"):
        value = entry.get(field)
        if value is not None and str(value) != "":
            return f"{field}={value}"
    return None


def _fetch_listing_page(
    url: str, headers: dict[str, str], folder_id: str, page: int, order_dir: str | None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    params: dict[str, Any] = {
        "folderId": folder_id,
        "workspaceId": settings.drime_workspace_id,
        "perPage": _PAGE_SIZE,
        "page": page,
    }
    if order_dir is not None:
        params["orderBy"] = "name"
        params["orderDir"] = order_dir
    try:
        response = requests.get(url, headers=headers, params=params, timeout=(10, 45))
    except requests.RequestException as exc:
        raise RuntimeError("Drime API could not be reached") from exc
    if response.status_code in (401, 403):
        raise RuntimeError("Drime API credentials were rejected")
    if response.status_code == 429:
        raise RuntimeError("Drime API rate limit reached")
    if response.status_code != 200:
        raise RuntimeError(f"Drime API returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError("Drime API returned invalid JSON") from exc
    return _entry_list(payload)


def _list_children_direction(
    url: str, headers: dict[str, str], folder_id: str, order_dir: str | None
) -> tuple[list[dict[str, Any]], bool]:
    """One ordered pass over a folder: (unique entries, hit_wall).

    Drime's paging has a hard per-folder wall, verified against the raw
    API: perPage is clamped to 100 server-side and only the first 25
    pages return distinct entries -- page 26 onward repeats earlier
    entries, while last_page/total start fabricating values past the
    wall (last_page becomes page + 1). Trusting meta alone would loop
    forever appending repeats, so a pass also stops at the first page
    that yields no new entry ids and reports the wall. A short page --
    the honest end of a folder that fits the wall -- stops the pass
    immediately, exactly as the listing behaved before.
    """
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for page in itertools.count(1):
        if page > 10_000:
            raise RuntimeError("Drime listing did not terminate while paging one folder")
        page_entries, meta = _fetch_listing_page(url, headers, folder_id, page, order_dir)
        fresh: list[dict[str, Any]] = []
        for entry in page_entries:
            key = _entry_key(entry)
            if key is None or key not in seen:
                if key is not None:
                    seen.add(key)
                fresh.append(entry)
        entries.extend(fresh)
        if page_entries and not fresh:
            return entries, True  # repeat page: Drime's paging wall
        if len(page_entries) < _PAGE_SIZE:
            return entries, False  # short page: honest end of the folder
        last_page = meta.get("last_page") or meta.get("lastPage")
        if last_page is not None and page >= int(last_page):
            return entries, False
    raise RuntimeError("unreachable: itertools.count(1) never exhausts")


def _list_children(folder_id: str, api_key: str | None = None) -> list[dict[str, Any]]:
    """Every child of one folder.

    The ascending pass runs first, exactly as before. Only if it hits
    Drime's 2,500-entry paging wall does a second pass run, ordered by
    name descending (the undocumented orderBy/orderDir parameters,
    verified against the raw API to serve the folder from the other
    end), unioned by entry id -- raising the effective ceiling to
    5,000 per folder. If the descending pass is unavailable, the
    ascending result stands; a folder still truncated at the wall is
    reported loudly instead of passing as complete.
    """
    api_key = settings.drime_api_key if api_key is None else api_key
    if not api_key:
        return []

    url = f"{_api_base_url()}/drive/file-entries"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }
    entries, hit_wall = _list_children_direction(url, headers, folder_id, None)
    if not hit_wall:
        return entries

    known = {key for entry in entries if (key := _entry_key(entry)) is not None}
    recovered = 0
    desc_wall = False
    try:
        desc_entries, desc_wall = _list_children_direction(url, headers, folder_id, "desc")
    except Exception as exc:  # noqa: BLE001 -- undocumented params; ascending result stands
        logger.warning(
            "Drime descending listing pass unavailable for folder %s (%s); "
            "keeping the ascending entries",
            folder_id, type(exc).__name__,
        )
    else:
        for entry in desc_entries:
            key = _entry_key(entry)
            if key is None or key not in known:
                if key is not None:
                    known.add(key)
                entries.append(entry)
                recovered += 1
    if desc_wall or recovered == 0:
        logger.warning(
            "Drime listing for folder %s may be incomplete: paging wall reached "
            "at %d unique entries (Drime serves at most 2,500 per ordering); "
            "subdivide the folder in Drime to list it fully",
            folder_id, len(entries),
        )
    return entries


def _is_folder(entry: dict[str, Any]) -> bool:
    return (
        entry.get("is_folder") is True
        or entry.get("isFolder") is True
        or str(entry.get("type", entry.get("file_type", ""))).casefold() in {"folder", "directory"}
        or (entry.get("mime") or entry.get("mimeType") or entry.get("mime_type")) == _FOLDER_MIME
    )


def _normalise_file(entry: dict[str, Any], category: str | None) -> dict[str, Any] | None:
    file_hash = entry.get("hash") or entry.get("file_hash") or entry.get("download_hash")
    if not isinstance(file_hash, str) or not file_hash:
        logger.warning("Skipping Drime file entry without a download hash")
        return None

    # Prefer a human title. BeDrive/Laravel responses can carry the storage
    # slug in `name`/`file_name` ("1Bp DN-1Bp DN", "1dBRC5-1dBRC5") with the real
    # title in `display_name`/`original_name`, which is what surfaced hash names
    # next to properly titled files on the Books shelf.
    name = (
        entry.get("display_name")
        or entry.get("original_name")
        or entry.get("name")
        or entry.get("file_name")
    )
    if not isinstance(name, str) or not name.strip():
        return None
    name = name.strip()
    extension = str(entry.get("extension") or "").casefold().lstrip(".")
    mime_type = entry.get("mime") or entry.get("mimeType") or entry.get("mime_type") or mimetypes.guess_type(name)[0]
    if not mime_type and extension == "pdf":
        mime_type = "application/pdf"
    mime_type = mime_type or "application/octet-stream"
    size = entry.get("file_size")
    try:
        size = int(size) if size is not None else None
    except (TypeError, ValueError):
        size = None

    return {
        # The `drime~` prefix distinguishes Drime ids without changing the
        # existing PaperOut response shape.
        "id": f"drime~{file_hash}",
        "drime_hash": file_hash,
        "source": "drime",
        "name": name,
        "mimeType": mime_type,
        "size": str(size) if size is not None else None,
        "category": category,
    }


def _walk(folder_id: str, folder_name: str, path: tuple[str, ...], depth: int, output: list[dict[str, Any]],
          api_key: str | None = None, account_id: str = "drime") -> None:
    # No depth cap. A shallow bound silently hides real material -- a file nested
    # seven folders deep exists in Drime and simply never appears on the shelf,
    # with nothing to tell anyone it is missing. Recursion is bounded by the
    # folder graph itself; a cycle is already impossible because the API lists
    # children of a folder id and ids are not reused down a tree.
    for entry in _list_children(folder_id, api_key):
        name = str(entry.get("name") or entry.get("file_name") or "").strip()
        if not name:
            continue
        if _is_folder(entry):
            child_id = entry.get("id")
            if child_id is not None:
                _walk(str(child_id), name, (*path, name), depth + 1, output, api_key, account_id)
        else:
            # `path` is the chain of folders from the section root down to this
            # file's parent. Length 1 means the file sits directly in the section
            # root ("Books", "MANEB"), so it has no *sub*folder to name.
            # Previously this used `path[-1] or folder_name`, which labelled
            # root-level files with the section name itself; the frontend then
            # suppressed it as redundant and badged them "General".
            parent = path[-1] if len(path) > 1 else None
            normalized = _normalise_file(entry, parent)
            if normalized:
                normalized["drime_path"] = path
                # Which account owns this file: thumbnails (and humans reading
                # logs) need it to pick the right API key. Internal only --
                # PaperOut does not expose it to the frontend.
                normalized["drime_account"] = account_id
                output.append(normalized)


def _section_candidate_names(section: str, account: dict[str, Any] | None) -> set[str]:
    """Top-level folder names that belong to a section, for one account.

    Shared by the direct Drime walk and the panel-snapshot mapping so
    both paths slice shelves identically.
    """
    section_names = {
        name: _folder_names(name, account)
        for name in ("papers", "primary", "books", "notes", "marking-keys")
    }
    # Older deployments may still explicitly configure Primary in the papers
    # CSV. Give the dedicated school section precedence to prevent duplicates.
    section_names["papers"].difference_update(section_names["primary"])

    if section == "marking-keys":
        # Marking folders may be nested below a Past Papers folder, or directly
        # below the Drime root. Inspect only those known paper roots plus any
        # directly named marking-key roots, not Books, Notes, or Primary.
        candidates = set(section_names["marking-keys"])
        candidates.update(section_names["papers"])
        return candidates
    return section_names[section]


def _build_section_files(root_id: str, section: str, account: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Walk only the Drime root folders belonging to the requested section."""
    api_key = (account or {}).get("api_key")
    candidate_names = _section_candidate_names(section, account)

    results: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for root_entry in _list_children(root_id, api_key):
        if not _is_folder(root_entry):
            continue
        name = str(root_entry.get("name") or "").strip()
        folder_id = root_entry.get("id")
        if not name or folder_id is None or name.casefold() not in candidate_names:
            continue

        collected: list[dict[str, Any]] = []
        _walk(str(folder_id), name, (name,), 1, collected,
              api_key, (account or {}).get("id", "drime"))
        for file in collected:
            path = " / ".join(file.get("drime_path", ()))
            is_marking_key = bool(_MARKING_PATH.search(path))
            if section == "marking-keys" and not is_marking_key:
                continue
            # NOTE: a marking-key-looking path is *not* excluded from Papers.
            # It used to be, so a folder named "Biology 2023 Mark Scheme
            # Practice" made its ordinary papers vanish from Papers entirely —
            # a folder name silently deleting library content. The regex is now
            # only an extra signal for what to include under Marking Keys.

            file_hash = file["drime_hash"]
            if file_hash not in seen_hashes:
                seen_hashes.add(file_hash)
                results.append(file)
    return results


def _list_account_section_files(account: dict[str, Any], section: str,
                               force_refresh: bool) -> list[dict[str, Any]]:
    """One account's files for a section, with the per-account cache."""
    ttl = settings.library_cache_ttl_seconds
    cache_key = (account["id"], account["root_id"], section)
    now = time.monotonic()
    hit = _cache.get(cache_key)
    if not force_refresh and ttl > 0 and hit and now - hit[0] < ttl:
        return list(hit[1])

    with _cache_lock:
        hit = _cache.get(cache_key)
        now = time.monotonic()
        if not force_refresh and ttl > 0 and hit and now - hit[0] < ttl:
            return list(hit[1])
        files = _build_section_files(account["root_id"], section, account)
        _cache[cache_key] = (time.monotonic(), files)
        # One line per (re)build, so the backend log shows which accounts
        # actually listed and how much each shelf held. A missing account
        # is the absence of its line -- paired with the boot warning for an
        # unconfigured slot, "the second shelf is gone" stops looking like
        # "the second shelf is empty".
        logger.info(
            "Drime listing rebuilt: account=%s (%s) section=%s files=%d",
            account["id"], account.get("label", ""), section, len(files),
        )
        return list(files)


# --- panel library feed -------------------------------------------------------
# When PANEL_LIBRARY_FEED_URL is set, listings come from the panel
# downloader's snapshot (scanned on the panel's hardware) instead of
# walking Drime from this host. The backend only maps snapshot entries
# to shelves -- cheap dict work, no network -- and any feed failure
# falls back to the direct walk below, so the feed can only ever make
# listings faster, never emptier.

FEED_POLL_SECONDS = 300  # how often this host re-polls the panel snapshot
_feed_lock = threading.Lock()
_feed_cache: tuple[float, dict[str, Any]] | None = None


class _FeedUnavailable(RuntimeError):
    """The panel feed cannot serve a usable snapshot right now; the
    caller falls back to walking Drime directly."""


def _panel_feed_token() -> str:
    """Bearer token for the panel's /library.json, derived from the shared
    signing secret exactly as the panel derives it (see
    panel_downloader.service.library_feed_token)."""
    return hmac.new(
        settings.download_signing_secret.encode(),
        b"panel-library-feed-v1",
        hashlib.sha256,
    ).hexdigest()


def _fetch_library_feed(force_refresh: bool = False) -> dict[str, Any]:
    """The panel's library snapshot, poll-limited by a short RAM cache.

    Raises _FeedUnavailable on any transport/HTTP/shape problem, and on
    a snapshot that does not cover every configured account -- a
    partial snapshot must fall back loudly, not masquerade as an empty
    shelf.
    """
    global _feed_cache
    now = time.monotonic()
    with _feed_lock:
        hit = _feed_cache
    if not force_refresh and hit and now - hit[0] < FEED_POLL_SECONDS:
        return hit[1]

    base = settings.panel_library_feed_url.rstrip("/")
    url = f"{base}/library.json" + ("?refresh=1" if force_refresh else "")
    try:
        response = requests.get(
            url,
            headers={
                "Authorization": f"Bearer {_panel_feed_token()}",
                "Accept": "application/json",
            },
            timeout=180,
        )
    except requests.RequestException as exc:
        raise _FeedUnavailable("panel feed unreachable") from exc
    if response.status_code == 403:
        raise _FeedUnavailable("panel feed rejected our token (signing secret mismatch?)")
    if response.status_code != 200:
        raise _FeedUnavailable(f"panel feed answered HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise _FeedUnavailable("panel feed returned invalid JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise _FeedUnavailable("panel feed payload has no entries list")
    failed = payload.get("accounts_failed") or []
    if failed:
        raise _FeedUnavailable(f"panel scan failed for account(s): {', '.join(failed)}")
    configured = {a["id"] for a in _accounts() if a["api_key"]}
    ok = set(payload.get("accounts_ok") or [])
    if not configured.issubset(ok):
        missing = ", ".join(sorted(configured - ok)) or "-"
        raise _FeedUnavailable(f"panel snapshot missing configured account(s): {missing}")
    with _feed_lock:
        _feed_cache = (time.monotonic(), payload)
    return payload


def _section_files_from_feed_entries(
    entries: list[dict[str, Any]], account: dict[str, Any], section: str
) -> list[dict[str, Any]]:
    """Map one account's snapshot entries to a section's files, mirroring
    _build_section_files' filtering so feed and direct-walk listings
    agree: the top folder must be a candidate for the section,
    marking-keys keeps only marking-looking paths, hashes are
    de-duplicated within the account."""
    candidates = _section_candidate_names(section, account)
    results: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for item in entries:
        path = item.get("path") or []
        if not path or str(path[0]).strip().casefold() not in candidates:
            continue
        # Same category rule as _walk: the immediate parent folder when
        # nested below the section folder, else None.
        category = path[-1] if len(path) > 1 else None
        normalised = _normalise_file(item.get("entry") or {}, category)
        if not normalised:
            continue
        if section == "marking-keys" and not _MARKING_PATH.search(" / ".join(str(p) for p in path)):
            continue
        normalised["drime_path"] = tuple(path)
        normalised["drime_account"] = account["id"]
        if normalised["drime_hash"] not in seen_hashes:
            seen_hashes.add(normalised["drime_hash"])
            results.append(normalised)
    return results


def _section_files_from_feed(section: str, force_refresh: bool = False) -> list[dict[str, Any]]:
    """One section mapped from the panel snapshot, merged across accounts
    exactly like list_section_files' direct path."""
    snapshot = _fetch_library_feed(force_refresh)
    by_account: dict[str, list[dict[str, Any]]] = {}
    for item in snapshot["entries"]:
        if isinstance(item, dict):
            by_account.setdefault(str(item.get("account_id")), []).append(item)
    merged: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for account in _accounts():
        if not account["api_key"]:
            continue
        for item in _section_files_from_feed_entries(
            by_account.get(account["id"], []), account, section
        ):
            if item["drime_hash"] not in seen_hashes:
                seen_hashes.add(item["drime_hash"])
                merged.append(item)
    return merged


def list_section_files(section: str, force_refresh: bool = False) -> list[dict[str, Any]]:
    """Return Drime files for one section, merged across configured accounts.

    The library spans two Drime accounts, so every section is the union of
    each account's shelf. A hash present in both accounts (the same file
    uploaded twice) appears once -- the first account's copy wins. Any
    account failing to list raises, exactly as the single-account version
    did: a half-empty shelf must be loud, not silent.

    When a panel library feed is configured, listings are mapped from
    the panel's snapshot instead of walking Drime from here; any feed
    failure falls back to the direct walk below.
    """
    if section not in {"papers", "primary", "books", "notes", "marking-keys"}:
        return []

    accounts = [a for a in _accounts() if a["api_key"]]
    if not accounts:
        return []

    if settings.panel_library_feed_url:
        try:
            return _section_files_from_feed(section, force_refresh)
        except _FeedUnavailable as exc:
            logger.warning(
                "panel library feed unavailable (%s); listing Drime directly", exc
            )

    merged: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for account in accounts:
        for item in _list_account_section_files(account, section, force_refresh):
            file_hash = item["drime_hash"]
            if file_hash not in seen_hashes:
                seen_hashes.add(file_hash)
                merged.append(item)
    return merged

def clear_cache() -> None:
    global _feed_cache
    with _cache_lock:
        _cache.clear()
    with _feed_lock:
        _feed_cache = None
