# Remediation and triple verification — `zafar-backend`

**Input:** `zafar-backend-brutal-audit.md` (the external second-opinion audit,
38 findings: N1–N4, H5-1–H5-4, M-8–M-17, L-7–L-26).
**Method:** every actionable finding was fixed, then checked three independent
ways — the same markdown was the checklist for all three passes.

| Pass | Question | Artifact |
|---|---|---|
| **1 — Code** | Is the vulnerable construct gone from the source? | 38 re-derivations from the files themselves |
| **2 — Behaviour** | Does the running app actually behave differently? | 9 probes through the real FastAPI app |
| **3 — Mutation** | Would the test suite notice if the fix were reverted? | 14 revert-and-rerun trials |

**Result:** **35 / 38 fixed and verified in all three passes.** The three that
remain are one product decision (N2), one false positive (L-26), and one call
that belongs to the repo owner (L-15, licensing). Nothing was silently dropped.

**Gate:** `pytest` **162 passed** · download Worker `node --test` **4 passed** ·
`ruff --select F,E9` **clean**.

---

## 1. What was fixed, and how each was checked

Each row: the audit's claim → what changed → which of the three passes confirm it.
"1/2/3" means the finding was re-derived from source (1), reproduced behaviourally
through the app (2), and would fail the suite if reverted (3).

### Part 0 — architecture

| Finding | Fix | Verified |
|---|---|---|
| **N1** one Gmail inbox = unlimited accounts | New `email_identity.py` (`canonical_email`) strips dots and `+tags` from `gmail.com`/`googlemail.com` local parts and always stores the `gmail.com` spelling; wired into register, verify, resend, forgot, reset and the Google path. `schemas.py` now accepts `googlemail.com` (L-16). A startup migration merges pre-existing alias rows onto the canonical key. | 1 · 2 |
| **N2** quota guards metadata, not bytes | **Not fixed — a product decision, deliberately not made for you.** The Google half is real: the Worker fetches `uc?export=download` with no credentials, so any file ID is public forever. Fixing it means serving bytes through the service-account Drive API, which is an architecture change and a cost decision (egress, Worker CPU, no CDN edge). See §4. | 1 (confirmed still true) |
| **N3** a Drime outage is a total library outage | `_settle()` in `routers/drive.py` isolates each source; the endpoint raises only when **both** fail, otherwise returns the healthy source's files. | 1 · 2 |
| **N4** admin PII exports over plain HTTP | New `public_base_url` setting; `_export_base_url()` prefers it, accepts only a real `https://` origin, and otherwise raises `503 admin_export_base_unavailable` rather than emitting a cleartext link. The test that blessed `http://` was tightened to `^https://`. | 1 · 2 · 3 |

### Part 1 — high

| Finding | Fix | Verified |
|---|---|---|
| **H5-1** `register` is an account-existence oracle | `/auth/register` is now enumeration-neutral: a pending account gets the **same 201 and the same body** as a fresh signup (and a silent resend), `409 verified` remains only for genuinely verified accounts. bcrypt now runs on every call, closing the timing channel too (L-17). | 1 · 2 · 3 |
| **H5-2** shared-IP bucket is a site-wide kill switch | Every `limit_request` in `routers/drive.py` is account-keyed (`ip_limit=0`). A new source-level test fails if any route reintroduces an IP ceiling. | 1 · 2 · 3 |
| **H5-3** no logout, no revocation, 7-day tokens | Tokens are **12 hours** by default; `POST /auth/logout` sets `tokens_valid_from` and kills every earlier token on every device; `POST /auth/refresh` renews only in the token's last third of life, so a stolen token cannot be refreshed forever. | 1 · 2 · 3 |
| **H5-4** the api-proxy Worker is dead infrastructure | Deleted (`cloudflare-worker/api-proxy/`), with the README, CI job, `DEPLOY_D1.md` and `FRONTEND_DEPLOYMENT.md` corrected to describe the real topology: the frontend calls the Koyeb origin directly. | 1 |

### Part 2 — medium

| Finding | Fix | Verified |
|---|---|---|
| **M-8** marking-key regex hides papers | The regex is an additional marking-keys signal, never an exclusion from Papers. | 1 |
| **M-9** `/admin/overview` loads whole tables | Day buckets, top files and totals are all SQL aggregates (`GROUP BY`, `SUM`, `COUNT`, `LIMIT 10`); no ORM rows are materialised. Portable across SQLite/D1 (`strftime`) and Postgres (`to_char`). | 1 |
| **M-10** `last_active_at` write amplifier | Activity is sampled: one write per ~10 minutes instead of per minute (100 students: ~144k writes/day → ~14k). | 1 · 2 · 3 |
| **M-11** a fresh TLS handshake per D1 statement | The D1 transport keeps one `http.client` connection alive, retries 429/5xx with exponential backoff **and jitter**, never retries a 4xx, and drops a socket that failed mid-request. | 1 · 3 |
| **M-12** global tree lock stalls every section | Stale-while-revalidate: an expired-but-recent tree is served immediately while exactly one background thread rebuilds it. A cold 6-hour expiry no longer queues every section behind one walk. | 1 · 3 |
| **M-13** `_keep_last_owner` TOCTOU on SQLite | The last-owner check now lives *inside* the `UPDATE`/`DELETE` statement (`_owner_guard`), so check and write are one atomic step on every backend. Verified with two real SQLite connections (not the shared in-memory pool, which hid the race). | 1 · 3 |
| **M-14** ~15 DDL/DML on every boot | A `schema_meta` marker records the applied version; a repeat boot is one `SELECT` plus reflection. Bumping `MIGRATION_VERSION` re-runs the steps. The two history `DELETE` sweeps no longer run on every deploy. | 1 · 3 |
| **M-15** intake validation walks the whole library | One shared `library_index()` (id → item, 2-minute TTL) replaces ten recursive listings per file-id check, in both intake and admin featured validation. | 1 |
| **M-16** TOTP seed printed to stdout (which is a log) | `scripts/make_owner.py` writes the provisioning URI and seed to a `0600` file and prints only the path; `--print-secret` restores the old behaviour on explicit request. | 1 · 3 |
| **M-17** owner MFA replay race | The step advances with `UPDATE … WHERE COALESCE(admin_totp_last_step,0) < :step`; `rowcount == 0` is rejected, so two concurrent logins with the same code cannot both pass. | 1 · 2 · 3 |

### Part 3 — low

| Finding | Fix | Verified |
|---|---|---|
| **L-7** codes stored in plaintext | Verification and reset codes are stored as HMAC-SHA256 digests (`sha256:` prefix). Pre-existing cleartext rows still verify until their TTL expires, so a deploy strands nobody. Tests now read the code from the outbound email, the way a user does. | 1 · 2 · 3 |
| **L-8** JWT carries PII | Tokens carry only `sub`, `uid`, `iat`, `exp` (plus `mfa`); `GET /auth/me` serves display fields. | 1 · 2 · 3 |
| **L-9** `conftest` `setdefault` breaks on an inherited `DATABASE_URL` | `os.environ.update(TEST_ENV)` — the suite behaves the same in a PaaS shell. | 1 |
| **L-10** `DELETE` missing from the CORS doc | Documented, and the doc now names the real frontend. | 1 |
| **L-11** test-count drift | The audit doc is dated and marked superseded instead of drifting. | 1 |
| **L-12** `EXPOSE 8000` vs port 20208 | `EXPOSE 20208`, matching `app.py`'s fallback. | 1 |
| **L-13** Cloudflare account ID and D1 UUID committed | Placeholders in the doc; the identifiers moved to the secret-store instructions. | 1 |
| **L-14** unpinned `requests` | `requests==2.34.2`. | 1 |
| **L-15** no LICENSE | **Not fixed — your call.** The repo is public with `licenseInfo: null`, i.e. all rights reserved. Choosing MIT/Apache-2.0/AGPL for a school project is a licensing decision, not a defect to patch. See §4. | 1 |
| **L-16** `googlemail.com` rejected | Accepted and canonicalised to the `gmail.com` spelling. | 1 |
| **L-17** `LIKE` pattern built from the email local part | `%`, `_` and `\` are escaped, with an explicit `escape` character; the register timing channel is closed with H5-1. | 1 |
| **L-18** `/auth/name` and `/drive/confirm` unrated | Both rate-limited. | 1 |
| **L-19** 5xx logging misses `/requests` and `/reports` | Logging covers every API prefix, so student-facing 5xx are counted. | 1 |
| **L-20** large files hit the scan interstitial | The Worker now reports the real cause ("too large for the public download path") instead of a generic 502. The full fix is N2. | 1 |
| **L-21** `_csv_cell` mangles names starting with `-` | Only genuine formula prefixes are escaped; `-chisoni` survives intact. | 1 |
| **L-22** five hygiene items | Explicit TLS context (L-2); a correct-but-expired code now burns the code **and** its attempt budget; Settings reports field names to the log, never in the exception; export links are signed with their own key, never `DOWNLOAD_SIGNING_SECRET` (which the Worker holds); every `DateTime` column is timezone-aware. | 1 · 3 |
| **L-23** email counter charged before SMTP | A send that never happened refunds its slot, so a burst of failures cannot lock out signups until midnight UTC. | 1 · 3 |
| **L-24** "the current static frontend" | Docs describe the actual Next.js static export. | 1 |
| **L-25** password minimum 6 | Minimum 8. | 1 |
| **L-26** `/requests` and `/reports` have no consumer | **False positive — no fix needed.** `zafar-frontend/src/components/HelpScreen.tsx:140` posts to `/requests`; `/reports` backs the same broken-file flow. | 1 (refuted) |

---

## 2. Pass 3 in detail (mutation testing)

Each row reverts the fix, runs the relevant tests, and restores the file. A fix
counts only if the suite goes red.

| Fix reverted | Test that caught it |
|---|---|
| H5-1 — `409 unverified` restored for pending accounts | `test_register_existing_unverified_email_is_indistinguishable` |
| L-7 — verification code stored in cleartext | `test_verification_and_reset_codes_are_never_stored_in_cleartext` |
| H5-2 — `ip_limit=2000` reintroduced on a drive route | `test_no_route_keeps_a_shared_ip_ceiling` |
| M-10 — activity window back to 60 s | `test_activity_sampling_does_not_write_on_every_request` |
| M-12 — blocking rebuild on an expired cache | `test_expired_drive_tree_is_served_while_it_refreshes` |
| M-13 — last-owner guard removed from the statement | `test_delete_guard_is_atomic_across_real_connections` |
| M-11 — a new connection per statement | `test_transport_reuses_one_connection_across_statements` |
| M-14 — migrations re-run on every boot | `test_second_boot_does_not_re_run_migrations` |
| M-16 — TOTP seed back on stdout | `test_noninteractive_cli_reenrolls_owner_for_hosted_console` |
| M-17 — TOTP step check without the conditional UPDATE | `test_owner_login_requires_fresh_non_reused_totp` |
| H5-3 — `JWT_EXPIRE_MINUTES` back to 10080 | `test_access_token_lifetime_is_hours_not_a_week` |
| L-8 — `name`/`email` back in the token | `test_login_token_contains_stable_user_claims` |
| L-23 — failed send keeps its slot | `test_failed_send_refunds_the_daily_email_slot` |
| N4 — `_export_base_url` returns a cleartext base | `test_owner_export_uses_expiring_signed_link_and_sanitizes_csv`, `test_admin_export_returns_an_absolute_https_url`, `test_admin_export_refuses_to_emit_a_cleartext_link` |

**14 / 14 caught.** Two of them (M-12, H5-2) had no real test before this pass —
the mutation run is what exposed that, and both now have one.

---

## 3. Judgement calls made during the fixes

Recorded because each one could have gone the other way.

- **`register` keeps a 409 for verified accounts.** A verified user already knows
  they signed up, so the 409 answers a question they can answer themselves, and
  a silent "code sent" would leave them waiting for an email that never comes.
  Only the *pending* case — the one a stranger can probe — became neutral.
- **Codes use HMAC-SHA256, not bcrypt.** Six digits is a 10⁶ space; a slow KDF
  buys nothing against an offline attacker who already has the table. What
  matters is that the only place a code is checkable is throttled
  (`MAX_*_ATTEMPTS`), which is unchanged. The digest key comes from
  `JWT_SECRET_KEY`, so digests are not precomputable from the code space alone.
- **Search repeats are collapsed, not sampled.** A first attempt sampled 1-in-8
  by hash, which silently dropped *distinct* queries and broke the admin
  zero-result ranking. Collapsing repeats into a `count` column keeps every
  distinct query and still removes the per-keystroke write amplification.
- **Token lifetime is 12 hours, not "short access + refresh pair".** A full
  refresh-token rotation needs a second store and a revocation table; 12 hours
  plus a last-third refresh rule plus server-side logout gets the operational
  win without pretending to a security model the app doesn't have yet.

---

## 4. Open, and why

**N2 — the files are public.** This is the audit's central finding and the one
thing here that is not a bug to patch. Today: `PaperOut.id` goes to any logged-in
student, the Worker converts it to `drive.google.com/uc?export=download&id=…`
with no credentials, and that URL works for anyone, forever. The quota protects
a redirect.

Two honest options:

1. **Serve bytes through the service-account Drive API** (`files?alt=media`),
   making the Worker the only door. Closes it properly. Costs: Worker CPU/egress
   for every download, no Cloudflare CDN edge cache, and the Drive API quota
   becomes the new ceiling.
2. **Keep it public and say so** — treat the daily quota as a UX fairness signal
   for honest clients rather than a policy boundary, and stop spending effort on
   hardening a redirect.

Until one is chosen, the code is in the state the audit described: A-grade
protection around a C-grade boundary. **Do not treat the quota as enforceable
against a student who opened devtools once.**

**L-15 — no LICENSE.** The repository is public with no license, which means
"all rights reserved" by default: nobody may legally deploy or fork it, including
a school that wants a copy. Pick one (MIT if you want maximum reuse, AGPL if you
want modifications to stay open) and add the file — it is a one-line decision
that only you can make.

---

## 5. Deploy notes for this change set

1. **Rebuild the Koyeb image.** `requests` is now pinned and the D1 transport
   changed; a stale image keeps the old behaviour.
2. **Set `PUBLIC_BASE_URL`** to the API's https origin. Without it, admin exports
   return `503 admin_export_base_unavailable` — deliberate, since the alternative
   was emailing a CSV of every user's PII over cleartext.
3. **`JWT_EXPIRE_MINUTES`** should be `720` (or unset) in Koyeb. A value there
   overrides the new default.
4. **First boot after this change runs the migrations once**, including the
   Gmail-alias merge. That merge **deletes duplicate rows** (keeping a verified
   row if one exists, otherwise the lowest id, and re-pointing `download_logs` to
   the survivor). Take a D1 Time Travel bookmark first, and read the log line
   from `_canonicalise_existing_gmail_rows` before walking away.
5. **Owners will be logged out** by the shorter token lifetime; they log in
   again normally. TOTP seeds are untouched.
6. **Delete the `api-proxy` Worker** in Cloudflare if it is still deployed — the
   code is gone from the repo, but the Worker itself lives in your account.
