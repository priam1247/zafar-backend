# Panel downloader

Serves library files from the X Systems panel, with the Cloudflare Worker not
involved.

```
student's browser -> panel (this) -> Drime -> back to the browser
```

Only Drime files for now. Google is a later step, because it needs a token that
expires hourly and nothing refreshes it yet.

## Why it exists

Downloads through the Worker fail for the largest Google books, because Google's
`uc` endpoint answers with an HTML virus-scan page instead of the file. Serving
from a machine you control also means the byte count is visible, so "did the
transfer actually finish?" becomes answerable.

## The contract

    GET /dl/drime/{fileId}?exp=<unix>&sig=<b64url>&name=<file>&ticket=<token>

1. Verify `sig`: HMAC-SHA256 over `"drime.{fileId}.{exp}.{ticket}"` with
   `STREAM_DL_SECRET`. The ticket is **inside** the signature, so it cannot be
   stripped from the URL to skip the allowance.
2. Refuse an expired `exp`.
3. Open the Drime download (headers only, no body yet), refusing a malformed
   `Range` with `416` before anything is fetched. If Drime cannot serve the
   file, **nothing has been charged**.
4. `POST {CLAIM_URL}/drive/claim/{ticket}` — the **only** place an allowance is
   spent. A repeated claim (resume, retry, second connection) is free, because the
   API itself is idempotent per ticket. A refused claim closes the Drime
   response unread.
5. Stream from Drime with `Range` forwarded, so an interrupted download resumes.

Also available: `GET /healthz`.

## Setup

Either upload the folder whole as `/home/container/panel_downloader/`, or put the
files straight into `/home/container/`. **Both work** — `run.py` detects which and
picks the right gunicorn target, and prints what it chose. Then:

```bash
cp panel_downloader/env.example panel_downloader/.env
# edit .env and fill in the three values below
```

| Setting | Value |
|---|---|
| `STREAM_DL_SECRET` | the API's `DOWNLOAD_SIGNING_SECRET`, character for character |
| `CLAIM_URL` | the API base, e.g. `https://bloody-brigitta-ahzafar-de9b1709.koyeb.app` |
| `DRIME_API_KEY` | the same Drime key the Worker uses |

`.env` is git-ignored, so these never reach GitHub. Values are read literally —
`$` and backticks are **not** expanded, because a mangled secret would show up as
a 403 that looks like a wrong password.

**Startup Command:** `python panel_downloader/run.py` for the folder layout, or
`python run.py` if the files are in the server root. Leave it alone afterwards,
and do not put `$SERVER_PORT` in it. If that text is not run through a shell, the literal
`$SERVER_PORT` reaches gunicorn and the server binds nothing; the process stays up
and answers nothing.

`run.py` reads `SERVER_PORT` itself, builds the gunicorn command, and prints what
it decided:

```
[run] command : gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:2747 panel_downloader.wsgi:application
```

- `--workers 1` — one process, so a ticket can never be claimed twice in parallel.
- `--threads 8` — serving a file is nearly all waiting on the network.
- `--timeout 0` — gunicorn's 30-second default would **cut every large download
  mid-transfer**. This one setting decides whether a book finishes.
- No `--access-logfile` — the access log writes full request URLs, and a signed
  download URL is a credential (the ticket alone claims for 24 h). Panel logs
  must never contain one. Error logging still goes to stderr.

## Proving it works

```bash
curl https://study.xsystemsdomains.xyz/healthz
# {"status":"ok","source":"drime"}
```

Then, with a real download:

1. On the website, start a download and copy the link the browser uses.
2. Replace the host with `https://study.xsystemsdomains.xyz`.
3. Open it. The link stays valid because the signature covers the path and query,
   **not the host**.

To prove the resume rather than assume it, cut the connection partway and ask for
the rest with `Range: bytes=<bytes you already have>-`. You must get `206` with a
`Content-Range` starting at exactly that byte; the two parts must join to make a
file that opens.

## When something fails

| You see | Cause |
|---|---|
| `503 {"status":"unconfigured","missing":"..."}` | A setting in `.env` is blank. The field names the one. |
| `403 Invalid signature` | `STREAM_DL_SECRET` differs from the API's `DOWNLOAD_SIGNING_SECRET`. One wrong character is enough. |
| `403 Link expired` | The link is older than the API's TTL (24 h). Get a fresh one. |
| `403 This download link is no longer valid` | The API rejected the ticket. |
| `429 Daily download limit reached` | Correct behaviour. `Retry-After` says when to return. |
| `404 Not found` | A `/dl/google/...` link, which this host does not serve yet, or a bad path. |
| `416 Range not satisfiable` | The `Range` header was malformed (or past the end of the file). Nothing was fetched or charged. |
| `502 Drime rejected the API key` | `DRIME_API_KEY` is wrong or expired. |
| `502 Drime returned a page instead of the file` | Drime sent HTML, not a PDF. Refusing beats saving a broken file. |
| `502 Drime did not honour the range request` | Drime answered 206 with a different window than asked. Refusing beats corrupting a resumed download. |
| `502 The download could not be started` | The panel could not reach `CLAIM_URL`. Check the API is up. |

## Auto-deploy from GitHub

Pushes to `main` under `panel_downloader/` deploy to this panel over SFTP
(and restart it, when configured). One-time setup is in
`docs/PANEL_GITHUB_DEPLOY.md` — the server `.env` is excluded from deploys
and is never overwritten.

## Turning it on for the website

Not done, and not needed to test. When you want it:

```
DOWNLOAD_PROXY_BASE_URL = https://study.xsystemsdomains.xyz
```

in Koyeb. Every newly minted link then points here; links already issued keep
working on the Worker until they expire. Put the old value back to undo it — no
deploy either way.

## Limits, stated plainly

- **Drime only.** `/dl/google/...` answers 404 rather than a broken file.
- **One process.** Chosen so a ticket is never claimed twice; concurrency comes
  from threads.
- **No byte accounting yet.** The service knows how many bytes it sent, but no
  code uses that number. Charging on completed transfers is possible later; it is
  not implemented.
- **It trusts the API** for the allowance. If `CLAIM_URL` is unreachable, it
  refuses to serve rather than serve uncharged.

## Copying Drive files into Drime

The panel can copy a Google Drive folder into Drime in the background
(`/admin/copy-drive`), preserving the folder structure and skipping
files Drime already has. It needs a Google credential in `.env`:
either `GOOGLE_SERVICE_ACCOUNT_JSON` (the backend's service-account
JSON, one unquoted line; private folders) or `GOOGLE_API_KEY`
(public folders only; listing with the key, downloads anonymous).
`DRIVE_ROOT_FOLDER_ID` optionally defaults the source folder.

Both endpoints demand the panel secret as a Bearer token:

    curl -X POST https://<panel-host>/admin/copy-drive \
      -H "Authorization: Bearer <STREAM_DL_SECRET>" \
      -H "Content-Type: application/json" \
      -d '{"folderId": "<drive-folder-id>"}'

    curl https://<panel-host>/admin/copy-drive/status \
      -H "Authorization: Bearer <STREAM_DL_SECRET>"

Progress (`copy uploaded ...`, `copy skipped ...`,
`copy failed ...`) goes to the panel log; the status endpoint carries
counts and the last failures. One copy runs at a time.
