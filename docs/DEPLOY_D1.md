# Running the backend on Cloudflare D1

The app keeps SQLAlchemy and its models. Only the database driver changes:
`d1_dbapi.py` sends each SQL statement to Cloudflare's D1 REST API.

## What D1 changes, and what it doesn't

- **Free and card-free.** D1 free limits: 5 GB total storage, 500 MB per
  database, 5M rows read and 100k rows written per day. Writes fail with an
  error once the daily limit is hit, until midnight UTC.
- **Backups are managed.** Time Travel gives 7 days of point-in-time restore
  on the free plan. Still keep an off-site export for anything important.
- **No interactive transactions.** Each statement commits on its own.
  `executemany()` runs as one atomic batch. `rollback()` cannot undo writes
  already sent, and logs a warning when that happens.
- **Every query is an HTTPS request** to Cloudflare. Expect more latency per
  request than a local database.
- **The API still needs a server.** D1 holds the data. Something must still
  run FastAPI. See "Where the API runs" below.

## 1. Create the database

In the Cloudflare dashboard: Workers & Pages → D1 → Create database, for example
`zafar`. Copy the **database UUID** and your **account ID**.

## 2. Create an API token

Cloudflare dashboard → My Profile → API Tokens → Create Token → custom token.
Give it **D1 Read** and **D1 Write** permission, scoped to your account. Keep the
token in the host's secret store. Never commit it.

## 3. Set the environment

```
DATABASE_URL=d1
CLOUDFLARE_ACCOUNT_ID=<account id>
D1_DATABASE_ID=<database uuid>
CLOUDFLARE_API_TOKEN=<token>
JWT_SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
```

## 4. Copy existing data (only if you have accounts in Neon)

```
python scripts/migrate_database.py --source "postgresql://...?sslmode=require" --target d1
```

The script refuses to write into a non-empty target, and it checks row counts on
both sides afterwards. It only reads from the source. If a copy is interrupted
halfway, rerun with `--reset-target` to drop and recreate the target tables —
that flag is the only supported recovery, and it is also why the default
refusal exists. A `postgresql://` source needs a driver the app itself does not
install: `pip install psycopg2-binary` first.

## 5. Smoke test before cutting over

1. Start the app with the variables above, then open `/health/db`. It should
   return `{"status": "ok", "db": "reachable"}`.
2. Register a test account, verify it, log in, and download one file.
3. Check the Cloudflare dashboard for the database's row counts.

## Things I could not verify from the build environment

The build environment could not reach Cloudflare's API, so these need checking
on the first live run:

- **Parameter types.** Cloudflare's docs type `params` as strings. The driver
  sends native JSON types (ints, floats, strings, null). If D1 rejects any of
  them, the fix is to stringify in `_convert_param`.
- **PRAGMA statements.** SQLAlchemy's `inspect()` runs `PRAGMA table_info` on
  startup. D1 should allow it, but confirm it.
- **Error messages.** Constraint violations are recognised by the text
  `constraint failed`. Confirm this matches D1's messages, so duplicate emails
  come back as a clean error and not a 500.

The automated tests use a fake D1 backed by SQLite. They cover the driver and the
ORM, not the live endpoint.

## Where the API runs: Koyeb (Free, Frankfurt)

The Koyeb service `zafar-backend` runs on the Free plan in Frankfurt at
`https://bloody-brigitta-ahzafar-de9b1709.koyeb.app`. Koyeb builds the existing
`Dockerfile`, and `app.py` reads the `PORT` it sets.

1. **Point the service at the D1-capable code.** The service deploys from
   GitHub; use `main` after the D1 support is merged, or select a maintained
   branch/commit that contains `d1_dbapi.py` and the related database changes.
   Avoid pinning a deployment to a short-lived Arena working branch.
2. **Set the environment variables.** Replace the old Neon `DATABASE_URL` and
   keep the other variables (Drive, SMTP, download signing) as they are.
   ```
   DATABASE_URL=d1
   CLOUDFLARE_ACCOUNT_ID=<cloudflare account id>
   D1_DATABASE_ID=<d1 database uuid>
   ```
   Put all three account identifiers in Koyeb **Secrets**, not plain variables —
   together with the API token they are the three inputs a Cloudflare API call
   needs, and this repository is public:
   - `CLOUDFLARE_API_TOKEN`
   - `CLOUDFLARE_ACCOUNT_ID`
   - `D1_DATABASE_ID`
   - `JWT_SECRET_KEY`

   The account ID and database UUID are not secrets on their own, but they are
   two of the three coordinates of the database, so they live in the secret
   store with the third rather than in a tracked file.
3. **Health check.** Set it to `/health`, which doesn't touch the database.
4. **Redeploy**, then open `/health/db`. It should return
   `{"status": "ok", "db": "reachable"}`.

The frontend calls this Koyeb origin directly (`NEXT_PUBLIC_API_URL` in the
Next.js build), so there is no API proxy to redeploy: the `api-proxy` Worker was
deleted because production never routed through it and it hard-coded an origin
that would silently go stale. The active download Worker is
`cloudflare-worker/download-proxy/`, which serves file bytes and is configured
with `DRIME_PROXY_BASE_URL` / `DOWNLOAD_SIGNING_SECRET` (plus
`PANEL_BASE_URL`, the panel origin, for the Worker).
The library is now Drime-only: the Worker proxies signed `/dl/drime/...`
URLs unchanged to the panel downloader (`https://study.xsystemsdomains.xyz`),
which fetches Drime via its own API client, verifies the signature, spends
the allowance (with claim backoff) and caches to disk. Point
`DRIME_PROXY_BASE_URL` at the Worker base URL, so there is exactly one
download host to deploy. (The standalone Drime Worker in
`cloudflare-worker/download-proxy-drime/` is retired -- nothing needs to
point at it any more.) Without `DRIME_PROXY_BASE_URL`, minting a download
link fails loudly (503 `drime_proxy_unconfigured`) instead of silently
pointing at the wrong host. The signing secret must match everywhere:
`DOWNLOAD_SIGNING_SECRET` here, `DL_SECRET` on the Worker, and
`STREAM_DL_SECRET` in the panel `.env`.

Koyeb's Free plan may sleep an idle service, so the first request after a quiet
period can be slow. D1 itself adds no wake-up delay.
