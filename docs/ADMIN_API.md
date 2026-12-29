# Admin API implementation and deployment

The portal contract is in the frontend repository at `docs/admin-portal.md`.
This API is mounted at `/admin`; every route re-reads the user's role from the
`users` row. A role claim in a JWT is never used as authorization. `NULL` role
means ordinary student. The frontend (`zafar-frontend`, a Next.js static
export) calls the routes described below directly and handles an unavailable API
with its own error gate.

## Safe bootstrap and owner MFA

The first owner is never selected by an HTTP request. Use an existing verified
account, from a trusted terminal connected to the production transactional DB:

```sh
python -m scripts.make_owner owner@gmail.com
```

The CLI writes the authenticator enrollment URI and secret once to a private
file (mode 0600) and prints only its path, so the seed never lands in a console
transcript, CI log, or log pipeline; delete the file after scanning it. Pass
`--print-secret` only when the terminal is genuinely your own. It then requires
a valid current TOTP before it writes the owner role. TOTP secrets are encrypted
with a key derived from `JWT_SECRET_KEY`, and accepted time steps cannot be
replayed. Keep `JWT_SECRET_KEY` stable to preserve the enrolled seed; rotating it
requires re-enrolling the owner's authenticator. To enroll another admin account
before assigning its role:

```sh
python -m scripts.make_owner --enroll editor@gmail.com
```

If a hosted one-shot console cannot provide interactive input, use
`python -m scripts.make_owner --enroll --non-interactive editor@gmail.com`.
This mode skips the code-confirmation prompt and writes the new encrypted seed,
but still only prints the path to the 0600 enrollment file. Use it only from a
trusted provider console; re-run it to replace the seed if it was copied
incorrectly. It does not change the account's existing role.

`POST /auth/login` accepts an optional `totp_code` form field. Owners with a
configured authenticator must provide it; returned owner JWTs carry the MFA
proof and all later protected requests check that proof against the current DB
role. The current frontend (`zafar-frontend` main, merged PR #39) conditionally
reveals the code field when it receives `401 admin_totp_required`, then submits
the code with the password form or Google JSON request. An owner without an
enrolled authenticator receives `403 admin_mfa_unavailable` and is directed to
server-side enrollment. Ordinary students and editor/viewer admins keep the
existing password flow; they are not prompted for an authenticator code.

## Implemented route scope

- `GET /admin/whoami`: any admin role; `401` unauthenticated and `403` students.
- `GET /admin/overview?days=14`: real account/download counts, zero-filled UTC
daily buckets, top downloaded files, and logged zero-result searches.
  `top_subjects` is omitted because the current production data has no reliable
  subject field; the backend does not infer one from filenames.
- `GET /admin/users?q=&limit=25&offset=0`: owner-only search and pagination,
  with verified status, provider, suspension, last activity, and confirmed
  download counts. Mutations are owner-only and audited: suspend/restore,
  send password-reset code, role change, delete.
- Student submissions are available at `POST /requests` and `POST /reports`.
  They require the same signed-in student token; email is taken from the
  authenticated account, never the request body. Requests accept a supported
  section, title, and optional note. Reports accept a file ID, reason, and
  optional note; the file ID must exist in the live library and its name is
  resolved server-side. Submissions carry no rate limit: the only request caps in
  this service are the four daily download allowances and `POST /auth/login`.
  The current frontend displays/resolves these queues but does not yet expose
  student intake forms. Example bodies are `{"section":"primary","title":"Standard 8 science","note":"Term two"}` and
  `{"file_id":"<catalogue-id>","reason":"broken download","note":"Optional details"}`.
- `GET/PATCH /admin/requests` and `/admin/reports` list and resolve the stored
  submissions and remain owner/editor routes. The queues contain only records
  actually submitted; no placeholder rows are created.
- `GET/PATCH /admin/settings`: persistent announcement, maintenance flag,
  featured IDs, and daily limits. Updated limits are read by both quota
  responses and download enforcement. `GET /site-config` exposes only the
  public display fields; the current student site consumes them for the
  announcement strip, maintenance screen, and featured badge.
- `POST /admin/email-broadcast` (owner-only, audited as `email.broadcast`):
  sends one plain-text announcement (`{"subject": "...", "body": "..."}`) from
  the branded Study Malawi sender to every non-suspended account with an
  email address, excluding the sender. Sends share the daily Gmail counter
  (500/day): at the ceiling the batch stops and the response reports
  `sent`/`failed`/`deferred` counts instead of failing silently. There is no
  per-user send tracking, so re-sending after a partial run re-mails users
  who already received it. Optional `image_id` (from
  `POST /admin/broadcast-image`, an owner-uploaded PNG/JPEG/GIF/WebP of at
  most 1 MB, previewed at `GET /admin/broadcast-image/{id}`) embeds that
  image inline in the mail. Optional `file_id` appends a
  "New in the library: <name> (<section>)" line and embeds the file's
  first-page thumbnail when it is a PDF and no uploaded image was given.
- **Maintenance flag closes the API, not just the site.** `PATCH
  /admin/settings {"maintenance": true}` makes every student request answer
  `503` with `{"detail": "...maintenance...", "maintenance": true}`,
  `X-Error-Code: maintenance`, `Retry-After: 300` and `Cache-Control: no-store`.
  Exempt, so the site stays operable and observable: `/health`, `/health/db`,
  `/site-config` (the frontend needs it to draw the notice), every `/admin/*`
  route, CORS preflights, and any request carrying an **owner** token — the
  person who has to turn it back on must not be locked out.
  Reads come from a 5-second cache, so a toggle takes effect within 5s. A
  database failure reads as *open*: a broken DB must never look like a
  deliberate closure.
- Owners can change account roles in the Users panel via
  `PATCH /admin/users/{user_id}` with `{"role":"owner"|"editor"|"viewer"|null}`.
  Owner assignment requires the target account to be active and have TOTP
  enrolled; conflict codes include `owner_mfa_not_enrolled`,
  `owner_account_suspended`, `last_owner`, and `self_role_change`.
- `GET /admin/audit`, `GET /admin/ops`, and signed five-minute CSV exports.
  Operations reports DB kind, SQLite file size only when directly measurable,
  and recorded API 5xx counts. It omits storage quota/usage and backups because
  no trustworthy provider/backup inventory is configured in this service.

Admin routes carry no rate limit; the daily download allowances and the login
limiter are the only caps in the service (see `docs/LIMITS.md`). Mutations
write their audit record in the same SQL transaction on Postgres/SQLite. On D1,
admin writes use the D1 atomic batch API explicitly; ordinary SQLAlchemy session
commits are not assumed to be transactional there.

`/admin/*` responses are `no-store` and `X-Robots-Tag: noindex, nofollow`.
The static admin page itself remains unlinked from student pages and is also
blocked from indexing by its meta tag and `robots.txt`.
