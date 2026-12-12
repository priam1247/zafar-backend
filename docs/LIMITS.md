# Limits

The complete list. There are **five** caps in this service: four daily download
allowances and one login limiter. Nothing else is capped — no per-minute request
budgets, no browse limits, no support-form limits.

If you are looking for a cap that is not on this page, it does not exist. Do not
add one without changing this file and the policy guard in
`tests/test_shared_ip_auth_limits.py`.

## 1. Daily download allowances

| Shelf | Per day | Shares with |
| --- | --- | --- |
| Past Papers | 10 | Primary (same bucket — a second shelf, not a second allowance) |
| Books | 3 | — |
| Notes | 3 | — |
| Marking Keys | 10 | — |

- Source of defaults: `config.py` (`daily_*_limit`).
- Editable at runtime: `PATCH /admin/settings` with `{"limits": {...}}`, keys
  `papers`, `books`, `notes`, `marking_keys`, each `0`–`1000`. A value of `0`
  disables that shelf entirely.
- Enforcement: a single conditional `INSERT` in `POST /drive/download/{file_id}`.
  No row inserted = limit already reached = `429 limit_reached`.
- Reset: midnight UTC, surfaced to users as 02:00 Malawi time.

### A unit is spent when bytes start moving, never on a ticket

`POST /drive/download/{file_id}` mints a signed URL and a ticket id but charges
nothing. The allowance is spent by `POST /drive/claim/{token}`, which the
download proxy calls on the first byte range. **That is the only place in the
service that spends a unit** — `POST /drive/confirm/{id}` is a deprecated no-op
kept so older clients do not error.

The ticket is part of the signed URL message (`source.fileId.expiry.ticket`). It
is deliberately *not* a separate query parameter the proxy reads: that would let
anyone delete `&ticket=` from the URL and download without ever touching the
allowance. A URL with a missing, stripped or altered ticket fails signature
verification with 403. Consequences:

- **Retrying is free.** An attempt that fails before transferring a byte costs
  nothing, so a broken file cannot eat a Books allowance.
- **Resuming is free.** A dropped connection re-requests the next byte range with
  the same URL; the claim is idempotent and answers `charged: false`.
- **Nothing is held "pending".** There is no five-minute window during which a
  failed attempt blocks the shelf.
- **Re-downloading a file the same day costs a second unit.** The claim is keyed
  to the ticket, not the file.

Previously a ticket *was* the charge, held for `download_link_ttl_seconds` and
released if unconfirmed. At a 30% success rate that made the effective Books
allowance under one book, and told students to come back tomorrow when the slot
would actually have cleared in five minutes.

## 2. Login limiter

| Scope | Limit | Window | Keyed by |
| --- | --- | --- | --- |
| `auth-login` | 10 | 60 s | email address |

The only request rate limit in the service. Keyed per account, not per IP, so a
shared school NAT or carrier gateway does not lock a class out.

Note: there is no other lockout on login (no failed-attempt counter, no
`locked_until`), so this limiter is the sole guard against password guessing.
Removing it would leave `POST /auth/login` unbounded.

## 3. What replaces the old attempt ceilings

The five-guesses-per-code limits on `/auth/verify` and `/auth/reset-password` are
gone. They failed the wrong person: a student mistyping a code on a phone was
locked out and had to request a new code, which spent another email slot — while
an attacker simply requested a fresh code, which reset the counter anyway.

What bounds guessing now:

| Flow | Bound |
| --- | --- |
| `POST /auth/verify` | The code's own 10-minute TTL (`CODE_TTL_MINUTES`). Wrong entries are a plain 400, every time. |
| `POST /auth/reset-password` | A **rolling per-account budget** of 25 wrong codes in a 6-hour window (`RESET_LOCKOUT_ATTEMPTS`), tracked via `users.reset_attempts_at`. Requesting a fresh code does **not** reset it. |
| `POST /auth/forgot-password` | Will not mint a new code while the account is inside that budget. |

The reset bound is deliberately **independent of code length**, so it stays
correct whatever the code format becomes, and it never touches the happy path —
25 mistypes in six hours is not a student, it is a script.

Codes are 6 digits with a 10-minute life and are stored as HMAC digests, never in
cleartext.

## 4. Removed on 2026-12-05 because they could fail a download or a signup

| Cap | Was | Now |
| --- | --- | --- |
| `email_daily_limit` | 500/day, then **429 until midnight** — locked every student out of signup and password reset | Still counted and logged, but exhaustion no longer fails the request. Gmail's own throttling produces a real delivery error instead. |
| `MAX_VERIFY_ATTEMPTS` / `MAX_RESET_ATTEMPTS` | 5 per code | Removed; see §3 |
| `drive_max_depth` | 6 — silently omitted anything nested deeper | No depth bound (verified to 12+ levels) |
| `limit_concurrency` | 50 — answered 503 as soon as the count was reached | None |
| `timeout_keep_alive` | 15 s | 75 s |
| Drime `_MAX_PAGES` | 1000 pages | Unbounded, terminating on `last_page`/a short page |

## 5. Timeouts that users experience as failures

Not caps, but they bound how large a file can succeed:

| Where | Value | Effect |
| --- | --- | --- |
| `download_link_ttl_seconds` | 86 400 s (24 h) | The signed URL is also the **resume handle**: a dropped transfer re-requests the next byte range with the same URL. A 5-minute lifetime made an interrupted 20 MB textbook unrecoverable. |
| `export_link_ttl_seconds` | 300 s | Signed CSV export URL lifetime. |

There is no longer a client-side file timeout. The old 90-second
`fetch().blob()` ceiling capped successful files at roughly 3 MB on a weak
connection; the browser's own downloader now streams to disk, has no JS timer and
resumes after an interruption.

## History

An earlier revision charged the allowance when a ticket was minted, held it for
five minutes if the download never confirmed, and capped a whole file transfer at
90 seconds in the browser. Together those turned ordinary mobile flakiness into
"out of downloads for today".

An earlier revision also carried 17 request caps, including a 30/min budget on
`/drive/download` and a 120/min budget on `/drive/confirm`. All were removed on
2026-12-05 at the owner's direction: the app exists to serve downloads, and a cap
that only ever fires on a legitimate retry storm is a bug. The `drive-*` caps
were unreachable anyway — the daily allowance always bound first.
