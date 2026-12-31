# Maintenance MUST checklist — verification record

**Contract:** `zafar-frontend/docs/backend-must-do-maintenance.md` (50 MUSTs, frozen 2026-12-31).
**Backend code verified:** `084bc73` (main, after PR #118) + one added pin test on this branch.
**Date:** 2026-12-31.
**Method:** code inspection (`file:line` below), test suite (**397 passed + 2 skipped**, ruff clean),
and live fetch of `GET /site-config` from production.

**Legend:** ✅ PASS = code + test evidence · 🌐 PASS-LIVE = also observed on production ·
⚙️ ENV = code ready, value lives in Koyeb env (confirm by eye) · 🔎 VERIFY = needs the
md §8 token run from a network that can reach Koyeb (this sandbox's egress is allowlisted
to GitHub/npm/PyPI only, so direct `curl` to Koyeb and header-level probes cannot run here) ·
N/A = frontend-side item, backend-consistent.

## 1–8 Config & propagation

| # | Status | Evidence |
| :--- | :--- | :--- |
| 1 | 🌐 PASS-LIVE | `/site-config` exempt (`main.py` `_MAINTENANCE_EXEMPT_PATHS`), handler has no auth dependency; live fetch without auth returned 200 JSON |
| 2 | 🌐 PASS-LIVE | `public_settings` (`site_settings.py`) returns `bool(row.maintenance)`; live body: `{"announcement":"…","maintenance":false,"featured":[]}` — real boolean |
| 3 | 🔎 VERIFY | Handler is one indexed single-row read; warm live fetch succeeded. Cold-start timing (≤8000 ms) needs the §8 run after idle sleep |
| 4 | ✅ PASS | `security_headers` sets `Cache-Control: no-store` for `/site-config` (`main.py` `no_store` paths); pinned by test. Live header check blocked by sandbox egress |
| 5 | ✅ PASS | No rate limiter touches `/site-config` (guard test: only `auth-login` + `admin` limiters exist); single-row read, no Drime/join |
| 6 | ✅ PASS | Single persisted row `admin_site_settings(id=1)` shared by all three routes (ORM + D1 upsert); restart-safe |
| 7 | ✅ PASS | `bust_maintenance_cache()` in the committing request, D1 (`routers/admin.py:725`) and ORM (`:746`); flip test reads `true` immediately |
| 8 | ✅ PASS | `/site-config` in exempt paths; test: 200 with `maintenance:true` while closed |

## 9–17 Enforcement

| # | Status | Evidence |
| :--- | :--- | :--- |
| 9 | ✅ PASS | HTTP middleware wraps routing/auth; unauthenticated blocked request → 503 test |
| 10 | ✅ PASS | `X-Error-Code: maintenance` (`main.py` middleware + exception-handler mapping); 6 test assertions. Not renamed (PR #117) |
| 11 | ✅ PASS | `Retry-After: 300` + `Cache-Control: no-store` on the refusal; test-pinned |
| 12 | ✅ PASS | Early return repeats security headers; CORSMiddleware outermost; `expose_headers=[X-Error-Code, Retry-After, X-Total-Count, …]` (`main.py`); CORS test asserts browser can read code |
| 13 | ✅ PASS | Single refusal path, always that one 503; no 401/403/429/404/empty-200 branch exists |
| 14 | N/A | Frontend retry behaviour; backend 503 is retryable-shaped (status only) |
| 15 | ✅ PASS | Non-owner 503 on `/drive/*`, `/requests`, `/reports`, `/admin/*` data routes; editor/viewer/student matrix test |
| 16 | ✅ PASS* | Allowlist in code: `/auth/` prefix; `/health`, `/health/db`, `/site-config`, `/docs`, `/openapi.json`, `/redoc`, `/admin/whoami`; `OPTIONS` skipped. *whoami see interpretation note below |
| 17 | ✅ PASS | Refusals recorded as `ApiErrorEvent(route="<path> [maintenance]")` (`main.py:532`) — labelled wave, separable in ops view |

## 18–25 Owner

| # | Status | Evidence |
| :--- | :--- | :--- |
| 18 | ✅ PASS | `_is_owner`: verified JWT → **DB row** `role=="owner"` and not suspended; forged-token, demoted-owner, editor, viewer tests |
| 19 | ✅ PASS | Owner through on `/drive/papers`, `GET/PATCH /admin/settings` (bypass + fresh-login reopen tests) |
| 20 | ✅ PASS | `test_owner_can_log_in_fresh_while_closed_and_reopen_the_site` (TOTP challenge → login → PATCH off → student through, no manual cache poke) |
| 21 | ✅ PASS | `whoami` returns `{email,name,role}` from the row (`routers/admin.py:242`); student 403 test |
| 22 | ✅ PASS | whoami exempt **and** owner-bypassed while closed; reachable-while-closed test (owner 200, editor 200, student 403) |
| 23 | ✅ PASS | whoami reads the row per request (no server cache to invalidate); demotion effective next request (test) |
| 24 | ✅ PASS | `role` claim on login/Google/refresh via `create_access_token` (`auth.py:79`, effective role, `student` for NULL rows); pinned for student login+refresh and fresh owner token. Server never reads the claim (grep-clean) |
| 25 | ✅ PASS | Signature-verified decode in `get_current_user`; `tokens_valid_from` enforced (`auth.py:129ff`) and set on logout (`routers/auth.py:601`); 720-min default (`config.py:22`) + lifetime test; refresh late-life only |

## 26–31 Auth

| # | Status | Evidence |
| :--- | :--- | :--- |
| 26 | ✅ PASS | `/auth/` prefix exempt; password login, Google, register (201), refresh all tested **while closed** |
| 27 | ✅ PASS | Form accepts `email` and/or `username` + `password` + optional `totp_code` (`routers/auth.py` login); username-only test added |
| 28 | ✅ PASS | `admin_totp_required` (401, login challenge test-pinned; Google resend path calls `_verify_owner_totp` with payload code) / `admin_mfa_unavailable` (403) |
| 29 | ⚙️ ENV | Code: audience = `settings.google_client_id`, empty → `503 google_not_configured`. **Confirm in Koyeb:** `511934392016-ehg3o0pfejjr9qhavvhj1uoo3aoq7knm.apps.googleusercontent.com` |
| 30 | ✅ PASS | Login/Google return `Token` JSON; no redirect/gating in auth router |
| 31 | ✅ PASS | Codes present: `email_not_verified`, `user_suspended`, `admin_featured_file_missing`, `limit_reached`, `rate_limited` (header in `rate_limit.py`); 429 carries `Retry-After` |

## 32–39 Settings, audit, admin

| # | Status | Evidence |
| :--- | :--- | :--- |
| 32 | ✅ PASS | `admin_access("owner")` on GET/PATCH (DB row via `get_current_user`); editor refused while closed (503) and open (403) |
| 33 | ✅ PASS | `model_dump(exclude_unset=True)` — any subset of `{announcement, maintenance, featured, limits}`; admin tests |
| 34 | ✅ PASS | PATCH returns `read_settings(...)` object; tests assert body |
| 35 | ✅ PASS | `"maintenance" in changes` + `bool(...)` — explicit `false` flips off (reopen tests) |
| 36 | ✅ PASS | `_validate_featured_ids` → `422 admin_featured_file_missing`; pinned `test_admin_api.py:214` |
| 37 | ✅ PASS | Exactly one `settings.update` audit per PATCH (fields sorted, actor email), same transaction (ORM) / same D1 batch; test pins both flips' details **and** zero `maintenance_on/off` rows |
| 38 | ✅ PASS | `limit_request(request, "admin", actor.email, limit=60, window=60, ip_limit=0)` on PATCH; guard-test policy amended deliberately; 409 guards `last_owner`, `self_role_change`, `owner_mfa_not_enrolled`, `owner_account_suspended` all present |
| 39 | ✅ PASS | `announcement` max_length **240** (`routers/admin.py:188`); boundary test: 241 → 422, 240 → 200. Plain text stored as-is (frontend escapes) |

## 40–50 CORS, downloads, quotas, deploy

| # | Status | Evidence |
| :--- | :--- | :--- |
| 40 | ⚙️ ENV | Code default is exactly `https://studymw.netlibrary.dpdns.org` (`config.py`); validator rejects wildcards, paths, non-HTTPS (HTTP localhost only), userinfo. **Confirm Koyeb env matches if set** |
| 41 | ✅ PASS* | `expose_headers` includes `X-Error-Code`, `Retry-After`, `X-Total-Count`; `forwarded_allow_ips` wired in `app.py` (Dockerfile entrypoint, `proxy_headers=True`), wildcard rejected by validator. *Env value (Koyeb proxy IPs) is yours to confirm; all limiters are identifier-keyed so behaviour is safe either way |
| 42 | ✅ PASS | `OPTIONS` never maintenance-blocked (middleware method check); preflight test |
| 43 | ✅ PASS | Signed URL is the only download path (`routers/drive.py` get_download_url), no unsigned fallback (grep-clean); `section` required param; `DRIME_PROXY_BASE_URL` required at startup (config validator); `/drive/confirm` idempotent no-op returning state |
| 44 | ✅ PASS | By design: tickets expire on TTL; middleware cannot revoke issued links (md accepts) |
| 45 | ✅ PASS | `cloudflare-worker/download-proxy/worker.js`: `PANEL_BASE_URL` required, `ALLOWED_ORIGINS` exact-match CORS, forwards `X-Error-Code` |
| 46 | ✅ PASS | Four buckets (`effective_limits`), UTC-midnight window (`routers/auth.py:194`), `GET /auth/quota`, `429 limit_reached` (`routers/drive.py:787`) + `Retry-After` |
| 47 | ✅ PASS | `X-Total-Count` set on paged library (`routers/drive.py:411`) and admin lists (`routers/admin.py:368`); exposed |
| 48 | 🔎 VERIFY | `/health` is a static handler; warm `/site-config` fetch OK. True cold-start (post-sleep) latency needs the §8 run from your network |
| 49 | N/A | `?api=` override is frontend-side. Backend analogue holds: origins validator permits HTTP only for localhost |
| 50 | ✅ PASS | Backend merges to `main` → Koyeb (this checklist's code via PRs #115–#118); panel untouched by those PRs; no Vercel deployment (backend PR "Vercel" checks are no-op GitHub-app previews) |

## DO NOT list

All honoured: no 401-for-maintenance; no maintenance checks in auth router;
code stays `maintenance`; bypass is DB-row `owner` only (never `is_admin()`,
never the JWT claim — grep-clean); `/site-config` uncached + unthrottled +
tokenless; flag cache busted in the PATCH request; no TTL extension, no
unsigned fallback; login form/TOTP codes/`/home` untouched (username fallback
is additive); deploy env vars untouched by maintenance code; 503 wave labelled
`[maintenance]`; root README untouched.

## Interpretation notes

- **#16 vs #21/#22:** the #16 allowlist omits `/admin/whoami`, but #21/#22 and
  handover §2.3 require it reachable while closed (owner signal). It is exempt;
  owner is additionally bypass-covered. Editor/viewer receive their role;
  students still 403 from the handler. No data route opens through it.
- **#16 superset:** `/redoc` exempt alongside `/docs` + `/openapi.json`.
- **#38 snippet** omits `ip_limit=0`; included per codebase convention for
  non-login limiters (shared-NAT safety), enforced by the guard test scan.

## What only your §8 run can close

From a network that can reach Koyeb, with real tokens:

1. Toggle on/off via PATCH; confirm `/site-config` flips on the very next poll
   both ways (#3, #7 live).
2. Header-level checks: `Cache-Control: no-store` on `/site-config` (#4),
   exposed `X-Error-Code`/`Retry-After` on a 503 (#12), preflight (#42).
3. Token matrix: student/editor/viewer → `503` + `code=maintenance`;
   owner → 200 (#15, #18); sign-in while closed never 503 (#26).
4. Cold-start timing after the service sleeps (#48, #3).
5. Koyeb env eyeball: `GOOGLE_CLIENT_ID` (#29), `ALLOWED_ORIGINS` (#40),
   `FORWARDED_ALLOW_IPS` (#41).

**Suite at verification:** 397 passed + 2 skipped (full), ruff clean under bare
defaults (changed files) and CI selection `F,E9`.
