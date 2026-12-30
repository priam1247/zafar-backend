"""First-page PDF thumbnails for the landing's featured resources.

Design constraints:
  * Real bytes only. A thumbnail is derived from the same file the shelf
    serves; nothing is invented or reused across files.
  * Resource bounds. Only the first page is rasterized; output dimensions and
    the served JPEG are capped, and files above the input cap are refused
    before any download is attempted.
  * Not a download path. No quota is spent and no ticket is issued; a thumbnail
    is a read-only peek at a resource the user may already see in the library.
  * Cached in-process for one hour, per file id. The renderer is deterministic
    per (file id, size), so re-rendering the same file is pure waste.
"""
from __future__ import annotations

import hashlib
import logging
import threading
import time

import fitz
import requests

from config import settings

logger = logging.getLogger(__name__)

# Longest output edge, in pixels. ~1.5x a 256px card for retina.
MAX_DIMENSION = 512
# Default JPEG quality for the preview; re-encode at reduced quality if the
# first pass exceeds the output cap.
JPEG_QUALITY = 82
JPEG_QUALITY_REDUCED = 60
# Hard cap on the served bytes. Generous, but a thumbnail must never be
# served as an uncapped image.
MAX_JPEG_BYTES = 1_000_000
# Refuse files this large before any download. The library's real books are
# far smaller; this is a resource guard, not a size policy.
MAX_INPUT_BYTES = 40 * 1024 * 1024
CACHE_TTL_SECONDS = 3600
CACHE_MAX_ENTRIES = 50
REQUEST_TIMEOUT = 30

_PDF_MAGIC = b"%PDF-"


class ThumbnailError(Exception):
    """Base class for expected thumbnail failures."""


class ThumbnailFetchError(ThumbnailError):
    """The source could not be read (network, auth, or empty/HTML body)."""


class ThumbnailTooLargeError(ThumbnailError):
    """The source file exceeds the input cap."""


class ThumbnailRenderError(ThumbnailError):
    """The PDF could not be rasterized (corrupt, empty, or unrenderable)."""


def _etag(file_id: str, size_bytes: object, jpeg: bytes) -> str:
    digest = hashlib.sha256(f"{file_id}:{size_bytes or 0}:{len(jpeg)}".encode()).hexdigest()
    return f'"{digest[:16]}"'


def _read_size(meta: dict) -> int:
    size = meta.get("size")
    try:
        return int(size) if size else 0
    except (TypeError, ValueError):
        return 0


def _fetch_drime(meta: dict) -> bytes:
    drime_hash = str(meta.get("drime_hash") or str(meta.get("id") or "").removeprefix("drime~"))
    if not drime_hash:
        raise ThumbnailFetchError("Drime file is missing a download hash")
    # The library spans two Drime accounts; a hash only exists under the key
    # of the account that owns the file. Listings tag each file with its
    # account ("drime_account"), so try that key first, then the other
    # account's key -- a stale/missing tag must not break previews.
    primary_key = settings.drime_api_key
    second_key = settings.drime2_api_key
    ordered = (
        [second_key, primary_key]
        if meta.get("drime_account") == "drime2"
        else [primary_key, second_key]
    )
    keys = [key for key in dict.fromkeys(ordered) if key]
    if not keys:
        raise ThumbnailFetchError("Drime is not configured")
    last_status: int | None = None
    for api_key in keys:
        try:
            resp = requests.get(
                f"{settings.drime_api_url.rstrip('/')}/file-entries/download/{drime_hash}",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/octet-stream, application/pdf, */*",
                },
                timeout=REQUEST_TIMEOUT,
            )
        except requests.RequestException:
            continue
        if resp.status_code == 200:
            return resp.content
        last_status = resp.status_code
    raise ThumbnailFetchError(
        f"Drime download returned {last_status}" if last_status else "Drime download failed"
    )


def fetch_pdf_bytes(meta: dict) -> bytes:
    """Fetch the source file's bytes, refusing over-cap files before download.

    Any failure to obtain the bytes -- a network error, a non-200 response,
    an empty body, or a non-PDF response -- is reported as ThumbnailFetchError
    so the route can answer 502 upstream_error rather than crash with a 500.
    """
    file_id = str(meta.get("id") or "")
    if not file_id:
        raise ThumbnailFetchError("File metadata has no id")
    size = _read_size(meta)
    if size and size > MAX_INPUT_BYTES:
        raise ThumbnailTooLargeError(
            f"File is {size} bytes, over the {MAX_INPUT_BYTES}-byte thumbnail cap"
        )
    try:
        content = _fetch_drime(meta)
    except ThumbnailError:
        raise
    except Exception as exc:  # requests errors, etc.
        raise ThumbnailFetchError("Source fetch failed") from exc
    if not content:
        raise ThumbnailFetchError("Source returned no bytes")
    if not content.startswith(_PDF_MAGIC):
        raise ThumbnailFetchError("Source did not return a PDF")
    return content


def render_page_1(pdf_bytes: bytes, max_dimension: int = MAX_DIMENSION) -> "fitz.Pixmap":
    """Rasterize the first page of a PDF to a pixmap bounded to max_dimension."""
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        try:
            if doc.page_count < 1:
                raise ThumbnailRenderError("PDF has no pages")
            rect = doc[0].rect
            max_side = max(rect.width, rect.height)
            if max_side <= 0:
                raise ThumbnailRenderError("PDF page has no usable dimensions")
            scale = min(max_dimension / max_side, 1.5)
            return doc[0].get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False)
        finally:
            doc.close()
    except ThumbnailError:
        raise
    except Exception as exc:  # FileDataError / RuntimeError / OSError
        raise ThumbnailRenderError("Could not render the PDF's first page") from exc


def render_thumbnail(
    pdf_bytes: bytes,
    max_dimension: int = MAX_DIMENSION,
    quality: int = JPEG_QUALITY,
    max_bytes: int = MAX_JPEG_BYTES,
) -> bytes:
    """Render the first page to a bounded JPEG."""
    pix = render_page_1(pdf_bytes, max_dimension=max_dimension)
    try:
        jpeg = pix.tobytes("jpeg", jpg_quality=quality)
    except Exception as exc:
        raise ThumbnailRenderError("Could not encode the preview") from exc
    if len(jpeg) > max_bytes:
        try:
            jpeg = pix.tobytes("jpeg", jpg_quality=JPEG_QUALITY_REDUCED)
        except Exception as exc:
            raise ThumbnailRenderError("Could not encode the preview") from exc
    if len(jpeg) > max_bytes:
        raise ThumbnailRenderError(f"Thumbnail exceeds the {max_bytes}-byte cap")
    return jpeg


_cache: dict[str, tuple[float, bytes, str]] = {}
_cache_lock = threading.Lock()


def get_thumbnail(file_id: str, meta: dict) -> tuple[bytes, str]:
    """Return (jpeg_bytes, etag) for a file, from cache when possible.

    Raises ThumbnailFetchError, ThumbnailTooLargeError, or ThumbnailRenderError.
    """
    key = str(file_id)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1], hit[2]

    content = fetch_pdf_bytes(meta)
    jpeg = render_thumbnail(content)
    etag = _etag(key, _read_size(meta), jpeg)

    with _cache_lock:
        if len(_cache) >= CACHE_MAX_ENTRIES:
            oldest = min(_cache.items(), key=lambda item: item[1][0])[0]
            _cache.pop(oldest, None)
        _cache[key] = (now + CACHE_TTL_SECONDS, jpeg, etag)

    return jpeg, etag
