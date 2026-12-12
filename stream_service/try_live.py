#!/usr/bin/env python3
"""Try the streaming service against the live API, without changing the API.

The website keeps using the Cloudflare Worker exactly as it does today. This
tool only asks the API for a real download ticket, then re-points that same
signed URL at the panel host, so the panel serves a file under a genuine
allowance claim.

Why re-pointing is legitimate and not a bypass: the signature covers
`source.fileId.expiry.ticket`, and the ticket is the HMAC over
`(download_id, user, category)`. The host is not part of it. The panel therefore
verifies a real signature and spends a real allowance unit on a real ticket,
exactly as the Worker would.

This is a test tool. It is not imported by the app and changes nothing.

Usage
-----
    # 1. Look at the library and find a file
    python stream_service/try_live.py list --email you@gmail.com

    # 2. Send that file to the panel instead of the Worker
    python stream_service/try_live.py test \\
        --email you@gmail.com --file-id <id> --source google \\
        --panel https://study.xsystemsdomains.xyz

The password is read with getpass, never taken from an argument, so it cannot
end up in your shell history. The bearer token is written to a 0600 file and
reused until it expires, so you are not asked to log in each time.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API = "https://bloody-brigitta-ahzafar-de9b1709.koyeb.app"
TOKEN_CACHE = os.path.join(os.path.expanduser("~"), ".zafar_try_live_token")
CHUNK = 64 * 1024


class Failure(RuntimeError):
    """Something went wrong in a way the message should explain precisely."""


# --- http -----------------------------------------------------------------------


def _request(url: str, method: str = "GET", data: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: float = 30):
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            return response.status, dict(response.headers), body
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()
    except urllib.error.URLError as exc:
        raise Failure(f"Could not reach {url}: {exc.reason}") from exc
    except OSError as exc:
        raise Failure(f"Could not reach {url}: {exc}") from exc


def _json(body: bytes) -> object:
    try:
        return json.loads(body.decode("utf-8") or "null")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _detail(body: bytes, headers: dict[str, str]) -> str:
    payload = _json(body)
    if isinstance(payload, dict):
        return str(payload.get("detail") or payload)[:300]
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return f"(empty response, X-Error-Code={headers.get('X-Error-Code') or 'none'})"
    return text[:300]


# --- authentication -------------------------------------------------------------


def _cached_token() -> str | None:
    """Reuse a token while it is valid; it is a bearer credential, so keep it
    out of argv and out of the world-readable part of the filesystem."""
    try:
        with open(TOKEN_CACHE, encoding="utf-8") as handle:
            token = handle.read().strip()
        return token or None
    except FileNotFoundError:
        return None


def _store_token(token: str) -> None:
    descriptor = os.open(TOKEN_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(token)


def login(api: str, email: str, password: str | None) -> str:
    cached = _cached_token()
    if cached and not password:
        return cached
    if not password:
        import getpass

        password = getpass.getpass(f"Password for {email}: ")
    body = urllib.parse.urlencode({"email": email, "password": password}).encode()
    status, headers, payload = _request(
        f"{api}/auth/login",
        method="POST",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    if status != 200:
        raise Failure(f"Login failed ({status}): {_detail(payload, headers)}")
    parsed = _json(payload)
    token = parsed.get("access_token") if isinstance(parsed, dict) else None
    if not token:
        raise Failure("Login succeeded but returned no access_token")
    _store_token(str(token))
    return str(token)


# --- API calls ------------------------------------------------------------------


def list_files(api: str, token: str, section: str, limit: int) -> list[dict]:
    query = urllib.parse.urlencode({"section": section, "limit": limit})
    status, headers, payload = _request(
        f"{api}/drive/papers?{query}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    if status != 200:
        raise Failure(f"Listing {section} failed ({status}): {_detail(payload, headers)}")
    parsed = _json(payload)
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    if isinstance(parsed, dict):
        for key in ("items", "papers", "results", "data"):
            value = parsed.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    raise Failure(f"Could not read the listing; got: {payload!r}"[:300])


def request_ticket(api: str, token: str, file_id: str) -> dict:
    """Ask for a download URL. This creates a DownloadLog row (unconfirmed, so it
    costs no allowance) and returns the signed URL for the Worker — which we are
    about to ignore, keeping only the signature and ticket."""
    query = urllib.parse.urlencode({"file_id": file_id})
    status, headers, payload = _request(
        f"{api}/drive/download/{urllib.parse.quote(file_id, safe='')}?{query}",
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    if status != 200:
        raise Failure(f"Could not get a ticket ({status}): {_detail(payload, headers)}")
    parsed = _json(payload)
    if not isinstance(parsed, dict) or "url" not in parsed:
        raise Failure(f"Unexpected ticket response: {payload!r}"[:300])
    return parsed


def rehost(signed_url: str, panel: str) -> str:
    """Point the signed URL at the panel, keeping path, query and signature."""
    parsed = urllib.parse.urlsplit(signed_url)
    panel_host = panel.rstrip("/")
    return f"{panel_host}{parsed.path}" + (f"?{parsed.query}" if parsed.query else "")


# --- streaming ------------------------------------------------------------------


def stream(url: str, out_path: str, interrupt_after: int | None = None) -> dict:
    """Download, optionally stopping early to prove the resume works.

    `interrupt_after` bytes are written, then the connection is dropped exactly
    as a mobile network would. Nothing is retried here; `resume` does that.
    """
    request = urllib.request.Request(url, headers={"Accept": "application/pdf"})
    written = 0
    started = time.monotonic()
    try:
        response_context = urllib.request.urlopen(request, timeout=60)
    except urllib.error.URLError as exc:
        raise Failure(
            f"could not connect to {urllib.parse.urlsplit(url).netloc}: {exc.reason}. "
            "Is the panel running, and is this the right host and port?"
        ) from exc
    except OSError as exc:
        raise Failure(f"could not connect to {urllib.parse.urlsplit(url).netloc}: {exc}") from exc
    with response_context as response:
        headers = dict(response.headers)
        status = response.status
        with open(out_path, "wb") as handle:
            while True:
                if interrupt_after is not None and written >= interrupt_after:
                    break
                try:
                    chunk = response.read(CHUNK)
                except (OSError, TimeoutError) as exc:
                    raise Failure(f"connection dropped while reading: {exc}") from exc
                if not chunk:
                    break
                handle.write(chunk)
                written += len(chunk)
    return {
        "status": status,
        "bytes": written,
        "seconds": max(0.001, time.monotonic() - started),
        "headers": headers,
        "url": url,
    }


def resume(url: str, out_path: str, total: int | None = None) -> dict:
    """Continue from the current file size, using the same signed URL.

    The service must answer 206 with a Content-Range starting exactly at the
    byte already held. Anything else means a resumed download would corrupt.
    """
    have = os.path.getsize(out_path)
    request = urllib.request.Request(
        url, headers={"Range": f"bytes={have}-", "Accept": "application/pdf"}
    )
    written = 0
    started = time.monotonic()
    try:
        response_context = urllib.request.urlopen(request, timeout=120)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as exc:
        raise Failure(f"could not reconnect to resume: {exc.reason}") from exc
    with response_context as response:
        headers = dict(response.headers)
        status = response.status
        with open(out_path, "ab") as handle:
            while True:
                chunk = response.read(CHUNK)
                if not chunk:
                    break
                handle.write(chunk)
                written += len(chunk)
    size = os.path.getsize(out_path)
    return {
        "status": status,
        "resumed_from": have,
        "bytes": written,
        "size": size,
        "content_range": headers.get("Content-Range"),
        "matches_expected": (total is None or size == total),
        "seconds": max(0.001, time.monotonic() - started),
    }


# --- commands -------------------------------------------------------------------


def cmd_list(args) -> int:
    token = login(args.api, args.email, args.password)
    files = list_files(args.api, token, args.section, args.limit)
    if not files:
        print(f"No files in section {args.section!r}. Is the library reachable?")
        return 1
    print(f"{len(files)} file(s) in {args.section}:\n")
    for item in files:
        file_id = item.get("file_id") or item.get("id") or ""
        name = item.get("name") or item.get("title") or "(no name)"
        source = item.get("source") or "google"
        print(f"  {name}\n    file_id: {file_id}\n    source : {source}\n")
    print("Pick one and run the test with --file-id and --source.")
    return 0


def cmd_test(args) -> int:
    token = login(args.api, args.email, args.password)
    ticket = request_ticket(args.api, token, args.file_id)
    worker_url = str(ticket["url"])
    panel_url = rehost(worker_url, args.panel)

    print("=" * 70)
    print("THE WEBSITE IS NOT INVOLVED IN WHAT FOLLOWS")
    print("It keeps using the Worker. Only this signed URL is redirected.")
    print("=" * 70)
    print(f"API ticket      : download_id={ticket.get('download_id')} expires_in={ticket.get('expires_in')}s")
    print(f"Worker URL host : {urllib.parse.urlsplit(worker_url).netloc}")
    print(f"Panel URL host  : {urllib.parse.urlsplit(panel_url).netloc}")
    print()

    out = args.out or os.path.join(os.getcwd(), f"try_live_{args.file_id[:12]}.pdf")
    if os.path.exists(out):
        os.remove(out)

    print(f"1. fetching through the panel -> {out}")
    try:
        first = stream(panel_url, out, interrupt_after=args.interrupt_after)
    except urllib.error.HTTPError as exc:
        body = exc.read()
        detail = _detail(body, dict(exc.headers or {}))
        print(f"   FAILED {exc.code}: {detail}")
        if exc.code == 403:
            print("\n   403 from the panel usually means STREAM_DL_SECRET on the panel")
            print("   does not match the API's DOWNLOAD_SIGNING_SECRET character for")
            print("   character. A wrong secret is the most common cause.")
        elif exc.code == 404:
            print("\n   404 means the panel's route did not match. Check that the")
            print("   service is running and that /healthz answers on the same host.")
        elif exc.code == 429:
            print("\n   429 means the daily allowance is spent. That is the service")
            print("   behaving correctly: it claimed a real ticket and the API said no.")
        elif exc.code == 502:
            print("\n   502 comes from the panel failing to claim or fetch. Check the")
            print("   panel's console for the line it logged at the same moment.")
        return 1
    except Failure as exc:
        print(f"   FAILED: {exc}")
        return 1

    print(f"   {first['status']}  {first['bytes']} bytes in {first['seconds']:.2f}s")
    print(f"   Accept-Ranges  : {first['headers'].get('Accept-Ranges')}")
    print(f"   Content-Length : {first['headers'].get('Content-Length')}")
    print(f"   Content-Type   : {first['headers'].get('Content-Type')}")
    print()

    if args.interrupt_after is None:
        print("2. full file fetched, nothing to resume.")
        print(f"\nDone. Open it to confirm it is really a PDF: {out}")
        return 0

    total = int(first["headers"].get("Content-Length") or 0) or None
    print(f"2. connection dropped after {first['bytes']} bytes, as a mobile network would")
    print(f"3. resuming from byte {first['bytes']} with the SAME signed URL")
    resumed = resume(panel_url, out, total)
    print(f"   {resumed['status']}  resumed_from={resumed['resumed_from']}  "
          f"added={resumed['bytes']}  now={resumed['size']} bytes")
    print(f"   Content-Range  : {resumed['content_range']}")
    print()

    ok = True
    if resumed["status"] != 206:
        print(f"   PROBLEM: expected 206 Partial Content, got {resumed['status']}.")
        print("            A 200 here means the file restarted from byte 0.")
        ok = False
    if not str(resumed["content_range"] or "").startswith(f"bytes {resumed['resumed_from']}-"):
        print("   PROBLEM: Content-Range does not start at the byte already held.")
        print("            The appended data would be misaligned and the file corrupt.")
        ok = False
    if total and resumed["size"] != total:
        print(f"   PROBLEM: final size {resumed['size']} != Content-Length {total}.")
        ok = False
    if ok and total:
        with open(out, "rb") as handle:
            head = handle.read(5)
        if head != b"%PDF-":
            print(f"   PROBLEM: file does not start with %PDF- (got {head!r}).")
            ok = False

    print(("RESULT: resume works. The file reassembled to exactly "
           f"{resumed['size']} bytes." if ok else "RESULT: resume is NOT correct; see above."))
    print(f"\nSaved: {out}")
    return 0 if ok else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Try the streaming service against the live API without touching the website."
    )
    parser.add_argument("--api", default=os.environ.get("ZAFAR_API", DEFAULT_API),
                        help=f"API base URL (default: {DEFAULT_API})")
    parser.add_argument("--email", required=True, help="your account email")
    parser.add_argument("--password", default=None,
                        help="omit this; you will be prompted instead of leaving it in shell history")
    sub = parser.add_subparsers(dest="command", required=True)

    listing = sub.add_parser("list", help="show files so you can pick one")
    listing.add_argument("--section", default="papers")
    listing.add_argument("--limit", type=int, default=10)
    listing.set_defaults(func=cmd_list)

    test = sub.add_parser("test", help="fetch a file through the panel and prove the resume")
    test.add_argument("--file-id", required=True)
    test.add_argument("--source", default="google", choices=["google", "drime"],
                      help="unused by the request; kept so the command reads honestly")
    test.add_argument("--panel", required=True, help="e.g. https://study.xsystemsdomains.xyz")
    test.add_argument("--out", default=None)
    test.add_argument("--interrupt-after", type=int, default=262144,
                      help="drop the connection after this many bytes (default 256 KiB)")
    test.set_defaults(func=cmd_test)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Failure as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
