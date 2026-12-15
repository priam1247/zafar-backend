"""
Google Drive wrapper. Talks to the Drive v3 REST API directly instead of
using the discovery client, which fetches and parses a large discovery
document before its first API call. This wrapper calls Drive v3 directly with
Google-authenticated HTTP instead, keeping startup/network overhead lower.
The required `google-auth-httplib2` and `httplib2` dependencies are explicit
in requirements.txt; the full Google API discovery client is unnecessary.

The recursive folder walk is still cached in-process with a TTL — the
biggest latency win regardless of transport.
"""

import json
import logging
import threading
import time
from functools import lru_cache

from config import settings

SCOPES = ["https://www.googleapis.com/auth/drive.readonly"]
DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"

_tree_cache: dict[str, tuple[float, list]] = {}
_tree_lock = threading.Lock()
# Set while a background rebuild is in flight, so N simultaneous misses start
# exactly one walk instead of queuing N walkers on _tree_lock.
_tree_rebuilding: set[str] = set()
logger = logging.getLogger(__name__)

# How long an expired cache may still be served while a background rebuild runs.
# Without this, the 6-hour TTL expiring meant every section's listing queued
# behind one global lock while the tree was walked cold — hundreds of sequential
# Drive calls at a 20s timeout each — and uvicorn started shedding at
# limit_concurrency=50. Serving slightly-stale data for a few minutes is a much
# smaller problem than a cold start that looks like an outage.
_STALE_SERVE_SECONDS = 60 * 30


@lru_cache
def _get_authorized_http():
    # Lazy import: keeps these libs out of the base memory footprint until
    # the first Drive request actually needs them.
    import google_auth_httplib2
    import httplib2
    from google.oauth2 import service_account

    if not settings.google_service_account_json:
        raise RuntimeError(
            "GOOGLE_SERVICE_ACCOUNT_JSON is not set — paste the full "
            "service_account.json content into that env var on Koyeb."
        )
    try:
        info = json.loads(settings.google_service_account_json)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"GOOGLE_SERVICE_ACCOUNT_JSON is not valid JSON: {exc}"
        ) from exc

    credentials = service_account.Credentials.from_service_account_info(
        info, scopes=SCOPES
    )
    return google_auth_httplib2.AuthorizedHttp(credentials, http=httplib2.Http(timeout=20))


def _drive_get(path: str, params: dict):
    from urllib.parse import urlencode

    http = _get_authorized_http()
    url = f"{DRIVE_API_BASE}/{path}?{urlencode(params)}"
    resp, content = http.request(url, method="GET")
    if resp.status != 200:
        raise RuntimeError(f"Drive API error {resp.status}: {content[:500]}")
    return json.loads(content)


def fetch_media(file_id: str) -> bytes:
    """
    Fetch a file's raw bytes from Drive through the service account.

    Same auth pipeline as the recursive listing; used by the thumbnail route
    for the first-page preview. Returns the exact bytes served by Drive, so
    the caller decides what to do with them (never truncated by us).
    """
    from urllib.parse import urlencode

    http = _get_authorized_http()
    # alt=media is the Drive v3 way to get a file's contents, not its metadata.
    url = f"{DRIVE_API_BASE}/files/{file_id}?{urlencode({'alt': 'media'})}"
    resp, content = http.request(url, method="GET")
    if resp.status != 200:
        raise RuntimeError(f"Drive media fetch error {resp.status}")
    return content


def _list_all(query: str, fields: str):
    files, page_token = [], None
    while True:
        params = {
            "q": query,
            "fields": f"nextPageToken, {fields}",
            "pageSize": 1000,  # max page size = fewest round-trips
        }
        if page_token:
            params["pageToken"] = page_token
        response = _drive_get("files", params)
        files.extend(response.get("files", []))
        page_token = response.get("nextPageToken")
        if not page_token:
            return files


def list_children(folder_id: str):
    """Returns immediate children (files + folders) of a given folder ID."""
    return _list_all(
        query=f"'{folder_id}' in parents and trashed = false",
        fields="files(id, name, mimeType, size)",
    )


def find_child_folder(parent_id: str, name: str):
    """
    Finds an immediate subfolder of parent_id matching `name`
    (case-insensitive). Returns its id, or None if not found.
    """
    target = name.strip().lower()
    for item in list_children(parent_id):
        if (item["mimeType"] == "application/vnd.google-apps.folder"
                and item["name"].strip().lower() == target):
            return item["id"]
    return None


def list_files_recursive(folder_id: str, max_depth: int | None = None, force_refresh: bool = False):
    """
    Walks the folder tree under folder_id and returns every non-folder
    file found, cached in-process for settings.drive_cache_ttl_seconds.
    Each file is tagged with "category" = the name of its immediate
    parent folder (e.g. "MSCE Maneb", "Junior").
    """
    ttl = settings.drive_cache_ttl_seconds
    max_depth = settings.drive_max_depth if max_depth is None else max_depth
    now = time.time()
    if not force_refresh and ttl > 0:
        hit = _tree_cache.get(folder_id)
        if hit and now - hit[0] < ttl:
            return hit[1]
        if hit and now - hit[0] < ttl + _STALE_SERVE_SECONDS:
            # Expired but still recent: answer immediately from the last walk
            # and refresh in the background. Nobody waits for the cold rebuild.
            _start_background_rebuild(folder_id, max_depth)
            return hit[1]

    results: list = []
    walk_failures = 0

    def _walk(fid, folder_name, depth, seen):
        # No depth cap: a shallow bound silently omits real material that exists
        # in the Drive tree, and the only symptom is a file that is "not there".
        #
        # What bounds the walk instead is the set of folder ids already visited.
        # That matters because Drive *shortcuts* (mimeType
        # application/vnd.google-apps.shortcut) can point at an ancestor, which
        # makes the folder graph cyclic; without this the walk recurses until
        # RecursionError, taking the whole library down. An id is visited once,
        # so a cycle costs one repeat and a legitimate diamond (a folder linked
        # from two places) is still listed under the first parent reached.
        for item in list_children(fid):
            if item["mimeType"] == "application/vnd.google-apps.folder":
                if item["id"] in seen:
                    continue
                seen.add(item["id"])
                try:
                    _walk(item["id"], item["name"], depth + 1, seen)
                except Exception as exc:  # noqa: BLE001 - one subfolder never hides the rest
                    nonlocal walk_failures
                    walk_failures += 1
                    logger.warning(
                        "Skipping unlistable folder %s (%s): %s",
                        item["name"], item["id"], exc,
                    )
            elif item["mimeType"] == "application/vnd.google-apps.shortcut":
                # A shortcut to a PDF is not something the shelf can download;
                # skipping prevents it appearing as a dead entry.
                logger.debug("Skipping Drive shortcut %s under %s", item["id"], folder_name)
            else:
                item["category"] = folder_name
                results.append(item)

    with _tree_lock:  # one thread rebuilds; concurrent requests wait then hit cache
        hit = _tree_cache.get(folder_id)
        now = time.time()
        if not force_refresh and ttl > 0 and hit and now - hit[0] < ttl:
            return hit[1]

        _walk(folder_id, None, 0, {folder_id})
        # A walk that skipped subfolders is only a partial picture of the
        # library. Caching it would serve the partial tree for the full TTL
        # and look like a genuinely empty section (or silently undercount),
        # so only a clean walk refreshes the cache. The next request rebuilds.
        if walk_failures == 0:
            _tree_cache[folder_id] = (time.time(), results)
        return results


def _start_background_rebuild(folder_id: str, max_depth: int) -> None:
    with _tree_lock:
        if folder_id in _tree_rebuilding:
            return  # one in-flight rebuild per folder is enough
        _tree_rebuilding.add(folder_id)

    def _rebuild():
        try:
            list_files_recursive(folder_id, max_depth=max_depth, force_refresh=True)
        except Exception:  # noqa: BLE001 - a failed refresh keeps the stale copy
            logger.exception("Background library refresh failed; keeping the cached tree")
        finally:
            with _tree_lock:
                _tree_rebuilding.discard(folder_id)

    threading.Thread(target=_rebuild, name="drive-tree-refresh", daemon=True).start()


def clear_cache():
    with _tree_lock:
        _tree_cache.clear()
        _tree_rebuilding.clear()
