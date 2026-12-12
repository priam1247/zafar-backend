# Streaming download service (alternative route)

A **separate, optional** download host that can replace the Cloudflare Worker for
some or all files. Nothing in the existing app imports it and it imports nothing
from the app, so deploying or deleting this folder cannot affect the current
download path.

It is **not wired up**. The API still mints Worker URLs until you set
`STREAM_DOWNLOAD_BASE_URL` (see "Wiring it up" below, which is a separate change
and has not been made).

## Trying it without touching the website

The website keeps using the Cloudflare Worker throughout this. Nothing below
changes the API, the Worker, or any environment variable they read. The only
thing that changes is where **one** signed URL points.

`try_live.py` asks your live API for a real download ticket, then moves that
same signed URL to the panel. That is safe because the signature covers
`source.fileId.expiry.ticket` and **not the host**, and the ticket is the HMAC
the API minted over `(download_id, user, category)`. So the panel verifies a real
signature and spends a real allowance unit on a real ticket, exactly as the
Worker would. It is not a bypass, and it is not mock data.

### 1. Find a file

```bash
python stream_service/try_live.py --email you@gmail.com list --section papers
```

You are prompted for the password; it is never taken from an argument, so it
cannot land in your shell history. The bearer token is cached in
`~/.zafar_try_live_token` with mode `0600` and reused until it expires.

### 2. Point one file at the panel

```bash
python stream_service/try_live.py --email you@gmail.com test \
    --file-id <the file_id from step 1> \
    --panel https://study.xsystemsdomains.xyz
```

It downloads through the panel, **deliberately drops the connection after
256 KiB as a phone network would**, then resumes from that byte with the same
URL and checks the result. Pass `--interrupt-after 0` to just fetch the file
whole.

A good result looks like this:

```
1. fetching through the panel -> try_live_<id>.pdf
   200  262144 bytes in 0.01s
   Accept-Ranges  : bytes
   Content-Length : 2000000

2. connection dropped after 262144 bytes, as a mobile network would
3. resuming from byte 262144 with the SAME signed URL
   206  resumed_from=262144  added=1737856  now=2000000 bytes
   Content-Range  : bytes 262144-1999999/2000000

RESULT: resume works. The file reassembled to exactly 2000000 bytes.
```

### If it fails, the message says which mistake it is

| What you see | What it means |
|---|---|
| `403 Invalid signature` | The panel's `STREAM_DL_SECRET` is not character-for-character the API's `DOWNLOAD_SIGNING_SECRET`. This is the most common first mistake. |
| `404` | The panel is running but the route did not match. Check `/healthz` on the same host. |
| `429` | The daily allowance is spent. Correct behaviour: it claimed a real ticket and the API refused. |
| `502` | The panel could not claim or could not fetch. Its console logs the reason at the same moment. |
| `could not connect ... Connection refused` | Nothing is listening on that host and port. The service is not running. |
| `PROBLEM: expected 206, got 200` | The panel restarted the file instead of resuming. The download would corrupt. |

Every one of these was reproduced and checked against a working panel, a panel
with the wrong secret, an unreachable panel, and a panel that answers 200 to a
range request.

### Turning it on for everyone, later

Only then does the API need to change, and that is a separate, reversible step:
point `make_signed_download_url()` at the panel instead of the Worker. Unsetting
that variable sends every download back to the Worker with no deploy. Until you
ask for it, nothing does this.

## Deploying on the panel, step by step

1. Copy this `stream_service/` folder into the server, keeping the folder name
   (`/home/container/stream_service/`), so `stream_service.wsgi` resolves.
2. Put `werkzeug==3.1.3` and `gunicorn==23.0.0` in the requirements file the
   install step reads, and set **Install dependencies on startup** to **On**.
3. Set **Startup Command** to `python stream_service/run.py` and leave it.
4. Set these environment variables:

   | Variable | Value |
   |---|---|
   | `STREAM_DL_SECRET` | the API's `DOWNLOAD_SIGNING_SECRET`, character for character |
   | `CLAIM_URL` | the API base URL, e.g. `https://<api-host>` (no trailing path) |
   | `ALLOWED_ORIGINS` | the frontend origin, e.g. `https://<site>` |
   | `DRIME_API_KEY` | the same key the API uses |

   Leave `GOOGLE_ACCESS_TOKEN` unset. The Drive path needs a token that expires
   in about an hour, and nothing here refreshes it yet, so start Drime-only.
5. Start it and read the console. You should see `[run] port : 2747`, the
   resolved command, then gunicorn's `Listening at: http://0.0.0.0:2747`.
6. Check the deployment without touching the API. Mint a ticket with
   `POST /drive/download/<file_id>`, copy the `url` it returns, and replace the
   host with `https://study.xsystemsdomains.xyz`. The signature does not cover
   the host, so the link stays valid and the file should download from the panel.
7. Then, and only then, point the API at it as described in "Wiring it up".

`STARTUP_COMMAND=python` and `INSTALL_DEPENDENCIES=On` are the two panel settings
most likely to be wrong, and both fail in ways that look like a broken app rather
than a wrong setting. `run.py` prints enough to tell them apart.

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

The WSGI entrypoint, which is what this deployment uses:

```bash
pip install -r stream_service/requirements.txt
STREAM_DL_SECRET=<same as DOWNLOAD_SIGNING_SECRET> \
CLAIM_URL=https://<your-api-host> \
ALLOWED_ORIGINS=https://<your-frontend-origin> \
SERVER_PORT=2747 \
python stream_service/run.py
```

Or the same thing without the launcher, for a host that does pass the command
through a shell:

```bash
gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:2747 \
    stream_service.wsgi:application
```

`stream_service/app.py` is a separate, optional ASGI entrypoint for a host that
runs `uvicorn` (`uvicorn stream_service.app:app`). It needs FastAPI, which the
panel's egg does not install. Both entrypoints share every decision through
`policy.py`, so they cannot disagree about what a download costs.

### On X Systems Hosting (the panel in use)

Their egg runs a **fixed** startup command that cannot be edited:

    /usr/local/bin/xs-web python

That wrapper installs `INSTALL_DEPENDENCIES` (this folder's `requirements.txt`)
and then executes `STARTUP_COMMAND`. Two facts follow from it:

- The startup command is a **variable**, not something you type, so a Procfile is
  never read. There is no Procfile here for that reason.
- The egg's default `STARTUP_COMMAND` is `python`, which is what you should
  **keep**. `python stream_service/run.py` is exactly what this deployment wants.

`run.py` then does the part a fixed command cannot: it reads `SERVER_PORT`,
builds the gunicorn command, and replaces itself with it.

Set **Startup Command** to:

    python stream_service/run.py

and leave it alone. Do not put `$SERVER_PORT` in it. If the egg does not pass
the variable through a shell, the `$` reaches gunicorn literally and the server
binds to a port name instead of a port — the process stays up and answers
nothing, which looks like a broken deploy rather than a config mistake.

What `run.py` decides, and why each part matters:

- `--workers 1` — a single process, so one ticket's allowance can never be
  claimed twice by two processes racing each other.
- `--threads 8` — serving a file is almost entirely waiting on the network, so
  threads give real concurrency without a second process.
- `--timeout 0` — gunicorn's default kills a request after 30 s, which would
  **cut every large download mid-transfer**. This one setting most directly
  decides whether a book finishes downloading.
- `--bind 0.0.0.0:$SERVER_PORT` — every interface, on the panel's own port, so
  the domain in front of it can reach the container.
- `--access-logfile -` — request lines in the console, so a failed download can
  be diagnosed from the panel alone.

It prints what it resolved before starting, so the console shows the port and
the command even when nothing else works:

    [run] port      : 2747
    [run] command   : gunicorn --workers 1 --threads 8 --timeout 0 ... --bind 0.0.0.0:2747 ...

If `STARTUP_COMMAND` has been set to a real gunicorn command, `run.py` respects
it and only substitutes the port. If it still contains `$PORT`, `$SERVER_PORT`,
`${PORT}` or `{{PORT}}`, those are replaced with the real number. A gunicorn
command with no `--bind` gets one added, because gunicorn's own default is
`127.0.0.1:8000` and nothing outside the container can reach that.

Verified live on a host port of 2747 with the egg's own `STARTUP_COMMAND=python`:
health, stream, a mid-file resume that reassembled byte-identical, the
completeness probe, 416 for an impossible range, and 429 with the API's
`Retry-After`.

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
