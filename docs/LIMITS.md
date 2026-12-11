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

### A failed download holds a slot for 5 minutes

A reservation row stops counting toward the allowance once
`download_link_ttl_seconds` (300s) passes without `POST /drive/confirm`. So a
failed attempt costs the user a slot for five minutes, not for the day.

This matters: at a 30% success rate, the effective Books allowance is under one
book. Fixes for download reliability do more for users than raising these
numbers.

## 2. Login limiter

| Scope | Limit | Window | Keyed by |
| --- | --- | --- | --- |
| `auth-login` | 10 | 60 s | email address |

The only request rate limit in the service. Keyed per account, not per IP, so a
shared school NAT or carrier gateway does not lock a class out.

Note: there is no other lockout on login (no failed-attempt counter, no
`locked_until`), so this limiter is the sole guard against password guessing.
Removing it would leave `POST /auth/login` unbounded.

## 3. Per-code attempt counters (not rate limits)

These are not request caps and are unaffected by the limits policy above. They
limit how many times a single emailed code can be guessed:

| Flow | Attempts per code | Then |
| --- | --- | --- |
| `POST /auth/verify` | 5 (`MAX_VERIFY_ATTEMPTS`) | code is dead, must resend |
| `POST /auth/reset-password` | 5 (`MAX_RESET_ATTEMPTS`) | code is dead, must request again |

Codes are 6 digits with a 10-minute life (`CODE_TTL_MINUTES`) and are stored as
HMAC digests, never in cleartext.

## 4. Timeouts that users experience as failures

Not caps, but they bound how large a file can succeed:

| Where | Value | Effect |
| --- | --- | --- |
| Frontend `FILE_TIMEOUT_MS` | 90 s | The whole file must arrive in 90 s. At ~300 kbps that is roughly 3 MB. |
| `download_link_ttl_seconds` | 300 s | Signed URL dies after 5 minutes. |
| `export_link_ttl_seconds` | 300 s | Signed CSV export URL lifetime. |

## History

An earlier revision carried 17 request caps, including a 30/min budget on
`/drive/download` and a 120/min budget on `/drive/confirm`. All were removed on
2026-12-05 at the owner's direction: the app exists to serve downloads, and a cap
that only ever fires on a legitimate retry storm is a bug. The `drive-*` caps
were unreachable anyway — the daily allowance always bound first.
