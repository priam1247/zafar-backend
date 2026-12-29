"""Copy library files from Google Drive into Drime, from this panel host.

    POST /admin/copy-drive          {"folderId": "...", "prefix": "..."}  (optional)
    GET  /admin/copy-drive/status

The copy runs in a background thread on this host: the service account lists
and downloads from Drive, each file is uploaded to Drime with its folder
path preserved (Drime auto-creates the folders), and files Drime already has
are skipped. One file is on disk at a time, so memory stays flat and the
panel's disk barely moves no matter how large the library is.

Stdlib only, like the rest of the panel. That is why the Google service
account JWT is signed with a small pure-Python RSA implementation below
instead of a crypto library this host does not have: RS256 signing is
pow(em, d, n) once the PKCS#8 key is parsed, and both halves are tested
against a real key in test_drive_copy.py.

Configuration (panel .env, see env.example):
    GOOGLE_SERVICE_ACCOUNT_JSON  the same service-account JSON the backend
                                 uses, as one unquoted line, OR
    GOOGLE_API_KEY             a bare Google API key (public folders
                                 only): listing uses the key, downloads
                                 are anonymous. No JSON involved.
    DRIVE_ROOT_FOLDER_ID         folder to copy from when the request does
                                 not pass folderId
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import mimetypes
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

logger = logging.getLogger("panel_downloader")

GOOGLE_API = "https://www.googleapis.com/drive/v3"
TOKEN_URL = "https://oauth2.googleapis.com/token"
FOLDER_MIME = "application/vnd.google-apps.folder"
GOOGLE_NATIVE_PREFIX = "application/vnd.google-apps."

# Drime's documented thresholds: the simple multipart-form upload is for
# files under 5 MiB; at/above that, use the S3 multipart flow with 5 MiB parts.
SIMPLE_UPLOAD_MAX = 5 * 1024 * 1024
PART_SIZE = 5 * 1024 * 1024
API_TIMEOUT = 60.0
TRANSFER_TIMEOUT = 300.0
READ_CHUNK = 1024 * 1024
# Same browser string the downloader uses; the anonymous uc? download page
# is friendlier to browsers than to Python-urllib.
_BROWSER_UA = (
    "Mozilla/5.0 (Linux; Android 13; Termux) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36"
)


class CopyError(RuntimeError):
    """A copy failure with a one-line, safe-to-show reason."""


# --- RS256 signing (stdlib only) ---------------------------------------------
#
# PKCS#8 PrivateKeyInfo ::= SEQUENCE { version, algorithm, privateKey OCTET }
# RSAPrivateKey          ::= SEQUENCE { version, n, e, d, p, q, ... }
# Signing is EMSA-PKCS1-v1_5: 0x00 0x01 FF..FF 0x00 || DigestInfo || H(msg),
# then one modular exponentiation. No padding oracle, no key ever leaves
# this process.

_SHA256_DIGESTINFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _read_tlv(data: bytes, pos: int):
    tag = data[pos]
    pos += 1
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    else:
        length = first
    return tag, data[pos : pos + length], pos + length


def _children(content: bytes):
    pos = 0
    while pos < len(content):
        tag, value, pos = _read_tlv(content, pos)
        yield tag, value


def rsa_numbers(pem: str):
    """(n, e, d) from a PKCS#8 (or PKCS#1) RSA private key PEM."""
    lines = [line.strip() for line in pem.splitlines() if line.strip()]
    body = "".join(line for line in lines if not line.startswith("-----"))
    der = base64.b64decode(body)
    _, top, _ = _read_tlv(der, 0)
    ints = [v for t, v in _children(top) if t == 0x02]
    if pem.startswith("-----BEGIN RSA PRIVATE KEY-----"):
        version, n, e, d = (int.from_bytes(v, "big") for v in ints[:4])
        return n, e, d
    # PKCS#8: the private key is the OCTET STRING member, itself a SEQUENCE.
    octets = [v for t, v in _children(top) if t == 0x04]
    if not octets:
        raise CopyError("service account key is not a readable RSA private key")
    _, inner, _ = _read_tlv(octets[0], 0)
    ints = [int.from_bytes(v, "big") for t, v in _children(inner) if t == 0x02]
    if len(ints) < 4:
        raise CopyError("service account key is not a readable RSA private key")
    _version, n, e, d = ints[0], ints[1], ints[2], ints[3]
    return n, e, d


def rs256_sign(pem: str, message: bytes) -> bytes:
    n, _e, d = rsa_numbers(pem)
    key_bytes = (n.bit_length() + 7) // 8
    digest_info = _SHA256_DIGESTINFO_PREFIX + hashlib.sha256(message).digest()
    padding = b"\xff" * (key_bytes - len(digest_info) - 3)
    encoded = b"\x00\x01" + padding + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), d, n)
    return signature.to_bytes(key_bytes, "big")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_assertion(info: dict, now: float | None = None) -> str:
    """The signed JWT exchanged for a Google access token."""
    now_seconds = int(time.time() if now is None else now)
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": info["client_email"],
        "scope": "https://www.googleapis.com/auth/drive.readonly",
        "aud": TOKEN_URL,
        "exp": now_seconds + 3600,
        "iat": now_seconds,
    }
    unsigned = ".".join(
        [
            _b64url(json.dumps(header, separators=(",", ":")).encode()),
            _b64url(json.dumps(claims, separators=(",", ":")).encode()),
        ]
    )
    signature = rs256_sign(info["private_key"], unsigned.encode())
    return f"{unsigned}.{_b64url(signature)}"


# --- HTTP plumbing -------------------------------------------------------------
#
# One seam, `_open`, wraps urlopen so tests can substitute a fake transport.
# JSON calls go through `_send_json` (error statuses come back as data);
# transfers (Drive download, Drime part PUTs) stream through `_open`
# directly. urllib raises HTTPError for >= 400, so both paths handle it.


def _open(request, timeout=API_TIMEOUT):
    return urllib.request.urlopen(request, timeout=timeout)


def _request(method: str, url: str, headers=None, body: bytes | None = None):
    return urllib.request.Request(url, data=body, headers=headers or {}, method=method)


def _try_json(raw: bytes):
    if not raw:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _send_json(method: str, url: str, headers: dict, body: bytes | None):
    """(status, parsed_json_or_None, raw_body). Transport failure raises."""
    request = _request(method, url, headers, body)
    try:
        response = _open(request, timeout=API_TIMEOUT)
    except urllib.error.HTTPError as error:
        try:
            raw = error.read() or b""
        except Exception:
            raw = b""
        return error.code, _try_json(raw), raw
    except (urllib.error.URLError, TimeoutError, OSError):
        host = urllib.parse.urlsplit(url).hostname or "upstream"
        raise CopyError(f"could not reach {host}")
    with response:
        raw = response.read() or b""
    status = getattr(response, "status", 200)
    if status >= 400:
        return status, _try_json(raw), raw
    return status, _try_json(raw), raw


def _drime_error(status: int, parsed, raw: bytes, api_key: str) -> str:
    message = ""
    if isinstance(parsed, dict):
        message = str(parsed.get("message") or "")
        if not message and isinstance(parsed.get("errors"), dict):
            parts = []
            for errs in parsed["errors"].values():
                if isinstance(errs, list):
                    parts.extend(str(e) for e in errs)
                else:
                    parts.append(str(errs))
            message = "; ".join(parts)
    if not message and raw:
        message = raw.decode("utf-8", "replace").strip().splitlines()[0] if raw.strip() else ""
    message = message.splitlines()[0] if message else ""
    if api_key:
        message = message.replace(api_key, "***")
    return f"Drime answered {status}: {message[:200]}" if message else f"Drime answered {status}"


def _drime_json(config, method: str, path: str, payload=None):
    headers = {
        "Authorization": f"Bearer {config.drime_api_key}",
        "Accept": "application/json",
    }
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    status, parsed, raw = _send_json(method, f"{config.drime_api_base}{path}", headers, body)
    if status not in (200, 201):
        raise CopyError(_drime_error(status, parsed, raw, config.drime_api_key))
    if isinstance(parsed, dict) and parsed.get("status") == "error":
        raise CopyError(_drime_error(status, parsed, raw, config.drime_api_key))
    return parsed or {}


def _workspace_id(config) -> int:
    try:
        return int(config.drime_workspace_id)
    except (TypeError, ValueError):
        return 0


# --- Google access -------------------------------------------------------------

_TOKEN = {"value": "", "expires_at": 0.0}


def google_access_token(sa_json: str, *, now: float | None = None) -> str:
    """Access token for the service account, cached until shortly before expiry."""
    current = time.time() if now is None else now
    if _TOKEN["value"] and _TOKEN["expires_at"] > current + 60:
        return _TOKEN["value"]
    try:
        info = json.loads(sa_json)
    except (ValueError, TypeError):
        raise CopyError("GOOGLE_SERVICE_ACCOUNT_JSON is not valid JSON")
    if not isinstance(info, dict) or not info.get("client_email") or not info.get("private_key"):
        raise CopyError("GOOGLE_SERVICE_ACCOUNT_JSON is missing client_email/private_key")
    assertion = build_assertion(info, current)
    form = urllib.parse.urlencode(
        {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}
    ).encode()
    status, parsed, _raw = _send_json(
        "POST", TOKEN_URL, {"Content-Type": "application/x-www-form-urlencoded"}, form
    )
    if status != 200 or not parsed or not parsed.get("access_token"):
        raise CopyError(f"Google token exchange failed ({status})")
    _TOKEN["value"] = parsed["access_token"]
    _TOKEN["expires_at"] = current + float(parsed.get("expires_in") or 3600)
    return _TOKEN["value"]


def _rfc3339_ms(value) -> int | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _drive_list_page(
    token: str | None, folder_id: str, page_token: str | None, api_key: str = ""
) -> dict:
    params = {
        "q": f"'{folder_id}' in parents and trashed = false",
        "fields": "nextPageToken,files(id,name,mimeType,size,modifiedTime)",
        "pageSize": "1000",
        "supportsAllDrives": "true",
        "includeItemsFromAllDrives": "true",
        "orderBy": "name",
    }
    if page_token:
        params["pageToken"] = page_token
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif api_key:
        # API-key mode: the key identifies the project, the folder's public
        # sharing does the access control. No token, no JSON.
        params["key"] = api_key
    url = f"{GOOGLE_API}/files?{urllib.parse.urlencode(params)}"
    status, parsed, _raw = _send_json("GET", url, headers, None)
    if status != 200 or parsed is None:
        raise CopyError(f"Drive listing failed ({status})")
    return parsed


def walk_drive(sa_json: str, root_id: str, api_key: str = ""):
    """(files, skipped) under root_id. Paths are '/Section/Sub/file.pdf'.

    Credential modes: service-account JSON (token mode; private folders) or
    a bare API key (public folders; Drive's API demands a credential even
    for public data, and a key is the smallest one there is).
    """
    if not sa_json and not api_key:
        raise CopyError(
            "no Google credential for listing: set GOOGLE_SERVICE_ACCOUNT_JSON "
            "or GOOGLE_API_KEY in .env"
        )
    files: list[dict] = []
    skipped: list[tuple[str, str]] = []
    stack = [(root_id, [])]
    while stack:
        folder_id, parts = stack.pop()
        page_token = None
        while True:
            token = google_access_token(sa_json) if sa_json else None
            page = _drive_list_page(token, folder_id, page_token, api_key=api_key)
            for entry in page.get("files", []):
                name = entry.get("name") or ""
                mime = entry.get("mimeType") or ""
                if mime == FOLDER_MIME:
                    stack.append((entry["id"], parts + [name]))
                elif mime.startswith(GOOGLE_NATIVE_PREFIX):
                    skipped.append(
                        ("/" + "/".join(parts + [name]), "Google-native file (no direct download)")
                    )
                else:
                    size = None
                    if entry.get("size"):
                        try:
                            size = int(entry["size"])
                        except (TypeError, ValueError):
                            size = None
                    files.append(
                        {
                            "id": entry["id"],
                            "name": name,
                            "size": size,
                            "mime": mime or mimetypes.guess_type(name)[0] or "application/octet-stream",
                            "modified_ms": _rfc3339_ms(entry.get("modifiedTime")),
                            "relpath": "/" + "/".join(parts + [name]),
                        }
                    )
            page_token = page.get("nextPageToken")
            if not page_token:
                break
    return files, skipped


def _stream_to_file(response, dest: str):
    """Stream an open response to dest; returns (size, sha256_hex)."""
    digest = hashlib.sha256()
    size = 0
    with response, open(dest, "wb") as out:
        while True:
            chunk = response.read(READ_CHUNK)
            if not chunk:
                break
            out.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _open_download(url: str, headers: dict, data: bytes | None = None, method: str = "GET"):
    request = _request(method, url, headers, data)
    try:
        return _open(request, timeout=TRANSFER_TIMEOUT)
    except urllib.error.HTTPError as error:
        raise CopyError(f"Drive download failed ({error.code})")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise CopyError("Drive download unreachable")


def _download(token: str, file_id: str, dest: str):
    """Stream one Drive file (token mode) to dest; returns (size, sha256_hex)."""
    url = (
        f"{GOOGLE_API}/files/{urllib.parse.quote(file_id, safe='')}"
        "?alt=media&supportsAllDrives=true"
    )
    response = _open_download(url, {"Authorization": f"Bearer {token}"})
    if getattr(response, "status", 200) not in (200, 206):
        raise CopyError(f"Drive download failed ({response.status})")
    return _stream_to_file(response, dest)


def _download_public(file_id: str, dest: str):
    """Anonymous uc? download for public files (API-key copy mode).

    Small public files come back as bytes directly; large ones get Google's
    interstitial confirm page, whose form is posted back -- the same dance
    the old Worker download path used to do.
    """
    headers = {"User-Agent": _BROWSER_UA}
    url = (
        "https://drive.google.com/uc?export=download&id="
        + urllib.parse.quote(file_id, safe="")
    )
    response = _open_download(url, headers)
    content_type = (response.headers.get("Content-Type") or "").lower()
    if "text/html" not in content_type:
        if getattr(response, "status", 200) not in (200, 206):
            raise CopyError(f"Drive download failed ({response.status})")
        return _stream_to_file(response, dest)
    with response:
        page = response.read(2 * 1024 * 1024).decode("utf-8", "replace")
    confirmed = _confirm_download(page, headers)
    content_type = (confirmed.headers.get("Content-Type") or "").lower()
    if "text/html" in content_type:
        with confirmed:
            confirmed.read(4096)
        raise CopyError("Drive download returned a page instead of the file")
    if getattr(confirmed, "status", 200) not in (200, 206):
        raise CopyError(f"Drive download failed ({confirmed.status})")
    return _stream_to_file(confirmed, dest)


def _confirm_download(page: str, headers: dict):
    """Second request after Google's interstitial page: confirm form or link."""
    fields: dict[str, str] = {}
    for name, value in re.findall(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', page):
        fields[name] = value
    for value, name in re.findall(r'<input[^>]*value="([^"]*)"[^>]*name="([^"]+)"', page):
        fields.setdefault(name, value)
    match = re.search(r'<form[^>]*action="([^"]+)"', page)
    if match and fields:
        action = html.unescape(match.group(1))
        body = urllib.parse.urlencode(fields).encode()
        post_headers = {**headers, "Content-Type": "application/x-www-form-urlencoded"}
        return _open_download(action, post_headers, data=body, method="POST")
    match = re.search(r'href="([^"]*uc\?export=download[^"]*)"', page)
    if match:
        href = html.unescape(match.group(1))
        if href.startswith("/"):
            href = "https://drive.google.com" + href
        return _open_download(href, headers)
    raise CopyError(
        "Drive download returned a page instead of the file (is the folder public?)"
    )


# --- Drime duplicate check -----------------------------------------------------
#
# POST /uploads/validate with [{name, size, relativePath-of-folder}] answers
# which files Drime already has. The element shape is documented loosely
# (strings or objects), so matching is by stripped path forms and a failed
# check degrades to "upload anyway" rather than aborting the whole copy.


def _dup_forms(entry) -> set[str]:
    forms: set[str] = set()
    if isinstance(entry, str):
        forms.add(entry.strip("/"))
    elif isinstance(entry, dict):
        rel = str(entry.get("relativePath") or entry.get("path") or "").strip("/")
        name = str(entry.get("name") or "")
        if rel and name:
            forms.add(f"{rel}/{name}")
        elif rel:
            forms.add(rel)
        elif name:
            forms.add(name.strip("/"))
    return forms


def _drime_duplicate_paths(config, files) -> set[str]:
    duplicates: set[str] = set()
    for start in range(0, len(files), 100):
        batch = files[start : start + 100]
        payload = {
            "files": [
                {
                    "name": item["name"],
                    "size": item["size"] or 0,
                    "relativePath": item["relpath"].rsplit("/", 1)[0],
                }
                for item in batch
            ]
        }
        try:
            parsed = _drime_json(config, "POST", "/uploads/validate", payload)
        except CopyError as error:
            logger.warning("copy: duplicate check failed (%s); uploading anyway", error)
            continue
        for entry in parsed.get("duplicates") or []:
            duplicates |= _dup_forms(entry)
    return duplicates


# --- Drime uploads -------------------------------------------------------------


def _extension(name: str) -> str:
    if "." not in name[1:]:
        return ""
    return name.rsplit(".", 1)[-1]


def _safe_field(value) -> str:
    return str(value).replace("\r", "").replace("\n", "")


def _safe_filename(name: str) -> str:
    return _safe_field(name).replace('"', "'")


def _upload_simple(config, tmp_path: str, item: dict, sha256hex: str) -> None:
    boundary = "----panel-drive-copy-" + secrets.token_hex(12)
    fields = [
        ("parentId", ""),
        ("workspaceId", str(_workspace_id(config))),
        ("relativePath", _safe_field(item["relpath"])),
    ]
    if item.get("modified_ms"):
        fields.append(("lastModified", str(item["modified_ms"])))
    if sha256hex:
        fields.append(("fileHash", sha256hex))
    body = bytearray()
    for key, value in fields:
        body += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
            f"{value}\r\n"
        ).encode()
    body += (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; '
        f'filename="{_safe_filename(item["name"])}"\r\n'
        f"Content-Type: {item['mime']}\r\n\r\n"
    ).encode()
    with open(tmp_path, "rb") as handle:
        body += handle.read()
    body += f"\r\n--{boundary}--\r\n".encode()
    headers = {
        "Authorization": f"Bearer {config.drime_api_key}",
        "Accept": "application/json",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    status, parsed, raw = _send_json(
        "POST", f"{config.drime_api_base}/uploads", headers, bytes(body)
    )
    if status not in (200, 201) or (
        isinstance(parsed, dict) and parsed.get("status") not in (None, "success")
    ):
        raise CopyError(_drime_error(status, parsed, raw, config.drime_api_key))


def _put_part(url: str, data: bytes, mime: str, part_number: int) -> str:
    request = _request("PUT", url, {"Content-Type": mime}, data)
    try:
        response = _open(request, timeout=TRANSFER_TIMEOUT)
    except urllib.error.HTTPError as error:
        raise CopyError(f"Drime part {part_number} upload failed ({error.code})")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise CopyError(f"Drime part {part_number} upload unreachable")
    status = getattr(response, "status", 200)
    etag = response.headers.get("ETag") or response.headers.get("etag")
    with response:
        response.read()
    if status not in (200, 201):
        raise CopyError(f"Drime part {part_number} upload failed ({status})")
    if not etag:
        raise CopyError(f"Drime part {part_number} upload returned no ETag")
    return etag if etag.startswith('"') else f'"{etag}"'


def _upload_multipart(config, tmp_path: str, item: dict, sha256hex: str) -> None:
    size = os.path.getsize(tmp_path)
    extension = _extension(item["name"])
    created = _drime_json(
        config,
        "POST",
        "/s3/multipart/create",
        {
            "filename": item["name"],
            "mime": item["mime"],
            "size": size,
            "extension": extension,
            "workspaceId": _workspace_id(config),
            "relativePath": _safe_field(item["relpath"]),
        },
    )
    key = created.get("key") or ""
    upload_id = created.get("uploadId") or ""
    if not key or not upload_id:
        raise CopyError("Drime multipart create did not return key/uploadId")
    total_parts = -(-size // PART_SIZE) or 1
    try:
        urls: dict[int, str] = {}
        for start in range(1, total_parts + 1, 100):
            numbers = list(range(start, min(start + 100, total_parts + 1)))
            signed = _drime_json(
                config,
                "POST",
                "/s3/multipart/batch-sign-part-urls",
                {"key": key, "uploadId": upload_id, "partNumbers": numbers},
            )
            for entry in signed.get("urls") or []:
                try:
                    urls[int(entry["partNumber"])] = entry["url"]
                except (KeyError, TypeError, ValueError):
                    continue
        parts = []
        with open(tmp_path, "rb") as handle:
            for number in range(1, total_parts + 1):
                if number not in urls:
                    raise CopyError(f"Drime returned no URL for part {number}")
                data = handle.read(PART_SIZE)
                etag = _put_part(urls[number], data, item["mime"], number)
                parts.append({"PartNumber": number, "ETag": etag})
        _drime_json(
            config,
            "POST",
            "/s3/multipart/complete",
            {"key": key, "uploadId": upload_id, "parts": parts},
        )
    except Exception:
        try:
            _send_json(
                "POST",
                f"{config.drime_api_base}/s3/multipart/abort",
                {
                    "Authorization": f"Bearer {config.drime_api_key}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json.dumps({"key": key, "uploadId": upload_id}).encode(),
            )
        except Exception:
            pass
        raise
    entry_payload = {
        "filename": key.rsplit("/", 1)[-1],
        "size": size,
        "clientName": item["name"],
        "clientMime": item["mime"],
        "clientExtension": extension,
        "workspaceId": _workspace_id(config),
        "parentId": None,
        "relativePath": _safe_field(item["relpath"]),
    }
    if item.get("modified_ms"):
        entry_payload["lastModified"] = item["modified_ms"]
    if sha256hex:
        entry_payload["fileHash"] = sha256hex
    _drime_json(config, "POST", "/s3/entries", entry_payload)


def upload_file(config, tmp_path: str, item: dict, sha256hex: str) -> None:
    if os.path.getsize(tmp_path) < SIMPLE_UPLOAD_MAX:
        _upload_simple(config, tmp_path, item, sha256hex)
    else:
        _upload_multipart(config, tmp_path, item, sha256hex)


# --- the job -------------------------------------------------------------------


def _fresh_state() -> dict:
    return {
        "running": False,
        "started_at": None,
        "finished_at": None,
        "folder_id": "",
        "prefix": "",
        "error": "",
        "total": 0,
        "copied": 0,
        "skipped": 0,
        "failed": 0,
        "bytes_total": 0,
        "bytes_done": 0,
        "current": "",
        "failures": [],
    }


_state_lock = threading.Lock()
_state = _fresh_state()


def copy_status() -> dict:
    with _state_lock:
        snapshot = dict(_state)
        snapshot["failures"] = list(_state["failures"])
    return snapshot


def _update(**changes) -> None:
    with _state_lock:
        _state.update(changes)


def _increment(key: str, by: int = 1) -> None:
    with _state_lock:
        _state[key] += by


def _record_failure(path: str, error: str) -> None:
    with _state_lock:
        _state["failed"] += 1
        _state["failures"].append({"path": path, "error": error[:200]})
        if len(_state["failures"]) > 50:
            del _state["failures"][: len(_state["failures"]) - 50]


def start_copy(config, folder_id: str = "", prefix: str = "") -> bool:
    """Start the background copy. False when one is already running."""
    if not getattr(config, "google_service_account_json", "") and not getattr(
        config, "google_api_key", ""
    ):
        raise CopyError(
            "copy needs a Google credential to list Drive: set "
            "GOOGLE_SERVICE_ACCOUNT_JSON or GOOGLE_API_KEY in .env and restart"
        )
    if not config.drime_api_key:
        raise CopyError("copy is not configured on this panel: DRIME_API_KEY is missing")
    folder_id = (folder_id or "").strip() or config.drive_root_folder_id
    if not folder_id:
        raise CopyError("no Drive folder: pass folderId or set DRIVE_ROOT_FOLDER_ID in .env")
    with _state_lock:
        if _state["running"]:
            return False
        _state.update(_fresh_state())
        _state["running"] = True
        _state["started_at"] = time.time()
        _state["folder_id"] = folder_id
        _state["prefix"] = prefix or ""
    thread = threading.Thread(
        target=_run_copy, args=(config, folder_id, prefix or ""), daemon=True
    )
    thread.start()
    return True


def _run_copy(config, folder_id: str, prefix: str) -> None:
    tmpdir = tempfile.mkdtemp(prefix="drive-copy-")
    logger.info("copy started: folder=%s prefix=%r", folder_id, prefix)
    try:
        sa_json = config.google_service_account_json
        api_key = getattr(config, "google_api_key", "")
        files, skipped_native = walk_drive(sa_json, folder_id, api_key=api_key)
        clean_prefix = prefix.strip("/") if prefix else ""
        if clean_prefix:
            for item in files:
                item["relpath"] = "/" + clean_prefix + item["relpath"]
            skipped_native = [
                ("/" + clean_prefix + path, reason) for path, reason in skipped_native
            ]
        _update(
            total=len(files) + len(skipped_native),
            bytes_total=sum(item["size"] or 0 for item in files),
        )
        for path, reason in skipped_native:
            _increment("skipped")
            logger.info("copy skipped %s: %s", path, reason)
        duplicates = _drime_duplicate_paths(config, files) if files else set()
        tmp_path = os.path.join(tmpdir, "current")
        for item in files:
            _update(current=item["relpath"])
            if item["relpath"].strip("/") in duplicates:
                _increment("skipped")
                logger.info("copy skipped (already on Drime): %s", item["relpath"])
                continue
            try:
                if sa_json:
                    token = google_access_token(sa_json)
                    downloaded, sha256hex = _download(token, item["id"], tmp_path)
                else:
                    downloaded, sha256hex = _download_public(item["id"], tmp_path)
                item["size"] = downloaded
                upload_file(config, tmp_path, item, sha256hex)
            except CopyError as error:
                _record_failure(item["relpath"], str(error))
                logger.warning("copy failed %s: %s", item["relpath"], error)
            else:
                _increment("copied")
                _increment("bytes_done", downloaded)
                logger.info("copy uploaded %s (%d bytes)", item["relpath"], downloaded)
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        logger.info(
            "copy finished: copied=%d skipped=%d failed=%d",
            _state["copied"],
            _state["skipped"],
            _state["failed"],
        )
    except CopyError as error:
        _update(error=str(error))
        logger.error("copy job failed: %s", error)
    except Exception as error:  # a background thread must never die silently
        _update(error=f"unexpected error: {type(error).__name__}")
        logger.exception("copy job crashed")
    finally:
        _update(running=False, finished_at=time.time(), current="")
        shutil.rmtree(tmpdir, ignore_errors=True)
