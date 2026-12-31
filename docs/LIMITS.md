# Limits

The allowance caps are the four daily download allowances in §1, plus the
login limiter in §2. Beyond those, §6 lists every other hard limit in the
code (auth-code budgets and expiry, request-body sizes, the listing page
ceiling, token/link lifetimes, file-id length). There are no per-minute
request budgets on browsing, searching or downloading beyond §1–§2, and no
support-form limits.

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
- Enforcement: a single conditional `UPDATE ... WHERE confirmed = FALSE AND
  today's confirmed count < limit RETURNING id` in `POST /drive/claim/{token}`.
  No row returned = limit already reached = `429 limit_reached`.
- Reset: midnight UTC, surfaced to users as 02:00 Malawi time.

### A unit is spent when bytes start moving, never on a ticket

`POST /drive/download/{file_id}` mints a signed URL and a ticket id but charges
nothing — unless the allowance is already spent, in which case minting itself
refuses with 429 `limit_reached`, so the browser never navigates blind to a
link whose claim can only fail. The allowance is spent by `POST /drive/claim/{token}`, which the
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
| `auth-verify` | 10 | 60 s | email address |
| `auth-resend-burst` | 1 | 60 s | email address |
| `auth-resend-hourly` | 5 | 3600 s | email address |
| `auth-forgot` | 3 | 3600 s | email address |
| `auth-reset` | 10 | 60 s | email address (wrong guesses only) |
| `admin` (settings PATCH) | 60 | 60 s | owner email |

Every limiter is keyed per account, not per IP (`ip_limit=0`), so a shared
school NAT or carrier gateway does not lock a class out.

Note: there is no other lockout on login (no failed-attempt counter, no
`locked_until`), so the login limiter is the sole guard against password
guessing. Removing it would leave `POST /auth/login` unbounded.

## 3. What replaces the old attempt ceilings

The five-guesses-per-code limits on `/auth/verify` and `/auth/reset-password` are
gone. They failed the wrong person: a student mistyping a code on a phone was
locked out and had to request a new code, which spent another email slot — while
an attacker simply requested a fresh code, which reset the counter anyway.

What bounds guessing now:

| Flow | Bound |
| --- | --- |
| `POST /auth/verify` | `auth-verify` limiter (10/60 s per email), and the code is **invalidated after 10 wrong guesses** (`VERIFY_MAX_ATTEMPTS`) on top of its 10-minute TTL. Every failure — unknown account, already verified, wrong or dead code — is the same plain 400 `code_invalid`. |
| `POST /auth/reset-password` | **Match-first:** a correct, unexpired code always succeeds, whatever the budget says. Wrong guesses are bounded by the `auth-reset` limiter (10/60 s) and a **rolling per-account budget** of 25 wrong codes in a 6-hour window (`RESET_LOCKOUT_ATTEMPTS`), tracked via `users.reset_attempts_at`; at the budget, further wrong guesses get 429 `too_many_attempts` with `Retry-After` = seconds until the window frees. Requesting a fresh code does **not** reset the budget. |
| `POST /auth/forgot-password` | `auth-forgot` limiter (3/hour per email), and no new code is minted while the account is inside the wrong-code budget. Every code send (register, resend, forgot) is additionally bounded by `auth-resend-burst`/`auth-resend-hourly` and stops entirely at the daily Gmail ceiling (§4). |

The reset bound is deliberately **independent of code length**, so it stays
correct whatever the code format becomes, and it never touches the happy path —
the right code works on the first try regardless of the budget; 25 *wrong*
codes in six hours is not a student, it is a script.

Why the budget must survive requesting a fresh code: a new code invalidating
the old guesses does **not** by itself make guessing infeasible. Random guesses
against successive 6-digit codes accumulate probability — were each mint to
refill the budget, an attacker landing ~24 guesses per code would reach even
odds after about 28,000 reset requests. That is slow and noisy (one real email
to the victim per cycle), but it is not impossible, so the budget is tracked
per account, is not reset when a new code is minted, and minting is refused
while the account is inside it.

Codes are 6 digits with a 10-minute life and are stored as HMAC digests, never in
cleartext.

## 4. Removed on 2026-12-05 because they could fail a download or a signup

| Cap | Was | Now |
| --- | --- | --- |
| `email_daily_limit` | 500/day, then **429 until midnight** — locked every student out of signup and password reset | Counted durably; at the ceiling, code sends **stop**: register/resend answer 503 `email_delivery_failed`, reset codes are not staged. (For a while sends continued past the cap uncounted once the counter froze at 500 — the counter now gates again, with an honest error instead of a false success.) |
| `MAX_VERIFY_ATTEMPTS` / `MAX_RESET_ATTEMPTS` | 5 per code | Removed; see §3 |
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

## 6. Other hard limits (not download allowances)

| Limit | Value | Where | Effect |
| --- | --- | --- | --- |
| Login limiter | 10 per 60 s per email (`ip_limit=0`) | `routers/auth.py` -> `rate_limit.limit_request` | 429 on the 11th attempt in the window (§2) |
| Reset-code lockout | 25 wrong codes per rolling 6 h per account | `routers/auth.py` (`RESET_LOCKOUT_ATTEMPTS`) | Wrong reset guesses refused with 429 until the window passes; a correct code always succeeds (§3) |
| Auth code TTL | 10 minutes | `routers/auth.py` (`CODE_TTL_MINUTES`) | Code expires; request a fresh one |
| Request body (global) | 64 KiB | `main.py` (`MAX_REQUEST_BODY_BYTES`) | 413 on larger JSON bodies |
| Broadcast-image route body | 1.1 MB | `main.py` (`MAX_IMAGE_UPLOAD_BODY_BYTES`) | 413 on larger uploads (owner-only route) |
| Broadcast image file | 1,000,000 bytes | `routers/admin.py` (`_BROADCAST_IMAGE_MAX_BYTES`) | 413 `image_too_large` (owner-only) |
| Listing page size | max 200 (`le=200`) | `routers/drive.py` papers endpoint | Larger `limit` values rejected by validation |
| JWT access-token lifetime | 720 minutes (12 h) | `config.py` (`jwt_expire_minutes`) | Session expires; log in again |
| Download link TTL | 86 400 s (24 h) | `config.py` (§5) | Signed URL stops verifying |
| Export link TTL | 300 s | `config.py` (§5) | Signed CSV URL stops verifying |
| File-id length | max 256 chars | Panel `MAX_FILE_ID`; Worker `FILE_ID_PATTERN` | Longer ids rejected (404/400); real library ids are far shorter |

Soft limits that never deny a download: the Gmail mirror counter
(`email_daily_limit`, 500/day — counted, warned at 400, and sends stop at
500), the panel disk-cache size (2 GB cap with
oldest-first eviction; oversized files are served uncached), and listing
cache staleness (6 h TTL with a 30-minute stale-serve window while the
library rebuilds in the background).

Removed 2026-12-29: the Worker `file_too_large` branch. It was not a size
cap — it fired when Google returned an HTML page instead of bytes (the
anonymous download path against a restricted folder) and mislabeled the
failure as a per-file size limit. Drive downloads now use the
authenticated media endpoint; there is no file-size cap on downloads.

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
