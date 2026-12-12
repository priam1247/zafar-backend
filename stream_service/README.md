# Streaming download service (alternative route)

A **separate, optional** download host that can replace the Cloudflare Worker for
some or all files. Nothing in the existing app imports it and it imports nothing
from the app, so deploying or deleting this folder cannot affect the current
download path.

It is **not wired up**. The API still mints Worker URLs until you set
`STREAM_DOWNLOAD_BASE_URL` (see "Wiring it up" below, which is a separate change
and has not been made).

## Dependencies

`wsgi.py` imports only Werkzeug and gunicorn's runtime — no `requests`, no
FastAPI, no Starlette. That is deliberate: a Flask egg installs Flask and
gunicorn and nothing else, and one missing import stops the whole service from
starting rather than degrading a single feature. Every outbound call (the
allowance claim, fetching the file) uses `urllib` from the standard library.

Verified by building a venv containing only Flask + gunicorn and running the
full contract against it, including a resume mid-file.

## Why bother

Serving from a machine you control lets the transfer use the Drive **API**
(`alt=media`) instead of `drive.google.com/uc?export=download`. The `uc` endpoint
answers with an HTML virus-scan page for files it cannot scan in one pass, which
is what currently gives 502 for the largest books. This service streams those
files normally.

It also measures bytes, so "did the transfer actually finish?" becomes knowable —
something a browser-native download cannot report to the server.

## The contract (identical to the Worker)

    GET /dl/{source}/{fileId}?exp=<unix>&sig=<b64url>&name=<file>&ticket=<token>

1. Verify HMAC-SHA256 over `"{source}.{fileId}.{exp}.{ticket}"` with `STREAM_DL_SECRET`.
2. Reject an expired `exp`.
3. `POST {CLAIM_URL}/drive/claim/{ticket}` — **the only place an allowance is spent**.
4. Stream with `Range` → `206` + `Content-Range`, so a dropped connection resumes.
   `Accept-Ranges: bytes` must also be on the **200**; some clients only attempt
   a resume if the first response said ranges were supported.
5. An unsatisfiable `Range` is `416`, never a `200` with the whole file — a
   client would append a full copy onto its partial download and corrupt it.

The ticket is *inside* the signature. If it were a separate unsigned parameter,
deleting it from the URL would skip the claim and download for free — the exact
bug the Worker had.

## Running it

```bash
pip install -r stream_service/requirements.txt
STREAM_DL_SECRET=<same as DOWNLOAD_SIGNING_SECRET> \
CLAIM_URL=https://<your-api-host> \
ALLOWED_ORIGINS=https://<your-frontend-origin> \
uvicorn stream_service.app:app --host 0.0.0.0 --port 8090
```

### On a Flask/gunicorn panel (Pterodactyl-style)

Their egg boots Flask + gunicorn with a **sync** worker, which cannot serve an
ASGI app, so use the WSGI entrypoint instead:

```bash
gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:$SERVER_PORT \
    stream_service.wsgi:application
```

- `--workers 1` — a single process, so one ticket's allowance can never be
  claimed twice by two isolate processes racing each other.
- `--threads 8` — serving a file is almost entirely waiting on the network, so
  threads give real concurrency without a second process.
- `--timeout 0` — gunicorn's default kills a request after 30 s, which would
  **cut every large download mid-transfer**. This is the one setting that most
  directly decides whether a book finishes downloading.
- `$SERVER_PORT` — the panel assigns it. A hardcoded 8090 would not be reachable.

The same thing as a one-line comparison, installed into `.venv`:

```bash
gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:8090 \
    stream_service.wsgi:application
```

`procfile` holds the same command for hosts that read one, and
`stream_service/Dockerfile` is for hosts that want a container image.

Local smoke test without any network or Google credentials:

```bash
mkdir -p /tmp/fx && cp some.pdf /tmp/fx/file-123.pdf
FIXTURE_DIR=/tmp/fx STREAM_DL_SECRET=s3cret CLAIM_URL=http://127.0.0.1:8000 \
  uvicorn stream_service.app:app --port 8090
```

Then mint a ticket from the API and swap the host in the URL it returns from
`https://<worker>` to `http://127.0.0.1:8090`. The signature is host-independent,
so the same ticket works unchanged.

## Environment

| Variable | Required | Meaning |
| --- | --- | --- |
| `STREAM_DL_SECRET` | yes | Same value as the API's `DOWNLOAD_SIGNING_SECRET` |
| `CLAIM_URL` | yes | API base URL. Unset → 503, never uncharged bytes |
| `ALLOWED_ORIGINS` | no | Comma-separated; empty means reflect any origin |
| `GOOGLE_ACCESS_TOKEN` | for Drive | Short-lived OAuth token with Drive read scope |
| `DRIME_API_KEY` | for Drime | Same key the Worker uses |
| `FIXTURE_DIR` | no | Serve local files instead of upstream (dev only) |
| `CLAIM_TIMEOUT_SECONDS` | no | Default 10 |
| `UPSTREAM_CONNECT_TIMEOUT` / `UPSTREAM_READ_TIMEOUT` | no | Default 10 / 120 |

## Known limitations

- **`GOOGLE_ACCESS_TOKEN` must be refreshed externally.** This service
  deliberately holds no long-lived credential. Until a refresh mechanism is
  added, a deployment that needs Drive should run beside a token refresher, or
  use the Worker for Drive files and this host only for Drime.
- **No HTTPS termination of its own.** Put it behind Caddy/nginx. A plain `http://`
  URL is blocked as mixed content by the HTTPS frontend.
- **No per-ticket byte accounting yet.** The socket is here, so it can be added
  without touching the API.
- **No cache.** 20 GB of disk is only useful once a cache tier is written.

## Tests

```bash
python -m pytest stream_service/ -q     # 20 tests, no network, no credentials
```

They run as part of the normal `python -m pytest -q` at the repository root and
add nothing to the existing suite's requirements.

## Wiring it up (not done)

The API picks the host in exactly one function, `auth.py::make_signed_download_url`,
from `settings.download_proxy_base_url`. Routing some files here is:

```python
base = settings.stream_download_base_url or settings.download_proxy_base_url
```

plus a size threshold, since the tree already carries `size`. That change is
deliberately **not** in this folder's PR: until it lands, this service is inert.
