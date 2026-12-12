# Zafar Backend

FastAPI backend for the Zafar learning-materials library. The production
frontend origin is **`https://studymw.netlibrary.dpdns.org`**. Configure that
exact origin in `ALLOWED_ORIGINS` and in the download Worker. See [the deployment
notes](docs/FRONTEND_DEPLOYMENT.md).

The frontend was rewritten as a Next.js 16 static export (App Router, React 19,
Tailwind v4) and calls this API directly from the browser. Every endpoint,
field name, status code and custom header it relies on is locked by
[`tests/test_frontend_contract.py`](tests/test_frontend_contract.py) — that file
is the contract, so change it and the frontend together. Its source of truth is
`priam1247/zafar-frontend` at `main` (`7e25a17`).

## Supported databases

Only two `DATABASE_URL` values are accepted:

- `d1` — Cloudflare D1 over its REST API (production; see
  [deployment notes](docs/DEPLOY_D1.md))
- `sqlite:///path/to/file.db` — local SQLite (development/tests)

Any other scheme (including `postgresql://`) now raises at import, so a
misconfigured deployment refuses to boot instead of failing at request time. The
data layer depends on SQLite/D1 semantics in three places that do not port:
`RETURNING`-based id retrieval for the quota reservation, `ON CONFLICT ... WHERE`
for the email counter, and D1's atomic batch for audited admin mutations.

## Required deployment settings

The service intentionally fails during startup if any of these are blank:

- `JWT_SECRET_KEY`
- `DOWNLOAD_PROXY_BASE_URL`
- `DOWNLOAD_SIGNING_SECRET` (must match the Worker `DL_SECRET`)

The download Worker needs two things from this service, or downloads will not
work at all:

- **`DL_SECRET`** — the same value as `DOWNLOAD_SIGNING_SECRET` here. It signs
  the download URL and the ticket inside it.
- **`CLAIM_URL`** — this service's public base URL, e.g.
  `https://<your-host>` (no trailing path). The Worker calls
  `{CLAIM_URL}/drive/claim/{ticket}` when a download starts; that call is the
  only place a daily allowance is spent. If it is unset the Worker answers 503
  rather than serving files uncharged, so a missing `CLAIM_URL` is loud on
  purpose.
- `GOOGLE_SERVICE_ACCOUNT_JSON`
- `SMTP_USER` and `SMTP_PASS`

`DRIVE_ROOT_FOLDER_ID` defaults to the established Zafar Materials (Sorted)
folder (`1sldWsn1yN-bwKKh8jjfoPyk8kYqxhPeF`, "troy website"); override it with `DRIVE_ROOT_FOLDER_ID` only
if the library root changes. That folder must be shared with the service
account as Viewer, or every section resolves to nothing.

The optional Drime Cloud source can be enabled with `DRIME_API_KEY`; when
configured, its PDFs are combined with Google Drive by section. Primary School
is exposed separately as `section=primary` and shares the existing Papers
quota. The Drime API key must be stored privately in Koyeb and the download-
proxy Worker.

The only supported registration domain is `@gmail.com`: the current code
verification flow uses Gmail SMTP and the policy is validated at registration,
so the frontend should explain/check that before the student enters a password.
Do not broaden the policy until delivery to other providers has been tested.

Google Identity Services sign-in is available at `POST /auth/google`. It
requires the frontend OAuth **Web client ID** in the API's `GOOGLE_CLIENT_ID`
environment setting and the same ID in the frontend. The API verifies the
signed ID token's audience and verified Gmail address; it does not use or need
the OAuth client secret. With `GOOGLE_CLIENT_ID` unset, this endpoint returns
`google_not_configured` and does not accept sign-ins.

`ALLOWED_ORIGINS` is a comma-separated list of exact HTTPS origins, for example:

```text
ALLOWED_ORIGINS=https://studymw.netlibrary.dpdns.org
```

See [`.env.example`](.env.example) for the complete environment reference.

## API/frontend contract notes

- `GET /drive/papers?section=...` returns PDF items (50 by default, with
  `limit`/`offset` pagination); `X-Total-Count` is the filtered total across
  Google Drive and Drime before pagination. `GET /drive/categories?section=...`
  returns distinct sorted immediate-parent folder names for data-driven chips.
- A missing item in the cached Drive tree triggers one forced refresh before a 404.
- The folder contract (the five section names the app looks up, how categories and
  filter chips are derived, and the current tree with folder IDs) is documented in
  [`docs/DRIVE_STRUCTURE.md`](docs/DRIVE_STRUCTURE.md).
- Every limit in the service is listed in [`docs/LIMITS.md`](docs/LIMITS.md):
  four daily download allowances plus one login limiter, nothing else.
- `POST /drive/refresh` is intentionally not exposed to ordinary users.
- Auth and Drive responses use `Cache-Control: no-store`. All API responses add
  basic browser security headers. API errors preserve their string `detail` and
  may provide `X-Error-Code`, `X-Attempts-Remaining`, and `Retry-After` headers.
- Access tokens contain only `sub` (internal username), `uid`, `iat`, `exp` (and
  `mfa` for admin sessions) — no name or email, because bearer tokens end up in
  devtools, crash reports and proxy logs. Call `GET /auth/me` for display fields.
- Access tokens live 12 hours (`JWT_EXPIRE_MINUTES=720`). An open client renews
  with `POST /auth/refresh`, which only succeeds in the last third of a token's
  life (`JWT_REFRESH_AFTER_MINUTES`); `POST /auth/logout` invalidates every token
  issued before it, for every device on the account.
- Login accepts email or a legacy username. Quotas are separate UTC calendar-day
  buckets: papers (10), books (3), notes (3), and marking keys (10), configurable
  with `DAILY_PAPER_LIMIT`, `DAILY_BOOK_LIMIT`, `DAILY_NOTES_LIMIT`, and
  `DAILY_MARKING_KEYS_LIMIT`. `/auth/quota` returns actual per-bucket usage.

## Admin API

The backend admin router, real-data metrics, role checks, audit log, persistent
settings, moderation queues, exports, and first-owner/TOTP bootstrap are described
in [the admin API deployment notes](docs/ADMIN_API.md). The current frontend
contract is in `priam1247/zafar-frontend/docs/admin-portal.md`. Its login flow
supports owner TOTP for password and Google sign-in; the student site also reads
`/site-config`, and the portal exposes role management. Student submissions can
be made through authenticated `POST /requests` and `POST /reports`; the frontend
reports a broken file from its help screen through `POST /requests`.

## Run tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest

# Cloudflare Worker suites (no install step; they import the sources directly)
node --test cloudflare-worker/download-proxy/worker.test.mjs
```

Both run in CI (`.github/workflows/tests.yml`) on every push and pull request,
alongside a `ruff` errors-only check and a non-blocking `pip-audit`.
