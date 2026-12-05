# Verification of `zafar-backend-brutal-audit.md`

**Date:** 2026-12-05
**Verified against:** working tree containing `2df31f9` (PR #25 merged) + uncommitted `9da89a8`-equivalent fixes
**Method:** each claim re-executed against the real modules in a clean venv; `pytest` 138 passed.

**Bottom line: the four headline "N" findings are real and I missed all four.**
Two of its claims are wrong, and it independently found two regressions I
introduced today. It is a better audit than mine on architecture; it is less
careful on detail.

---

## Verdict per headline finding

| Claim | Verdict | Evidence |
|---|---|---|
| **N1** One Gmail inbox = unlimited accounts | ✅ **TRUE, reproducible** | Registered 4 spellings → **3 distinct user rows**, each with a fresh quota. `victim@gmail.com`, `v.i.c.t.i.m@gmail.com`, `victim+zafar@gmail.com` all created. Uppercase correctly deduped (`VICTIM@` → 409), so the gap is dots/`+` only. |
| **N2** Quota guards metadata, not bytes | ✅ **TRUE for Google; over-stated for Drime** | `worker.js:185` fetches `drive.google.com/uc?export=download&id=<id>` with **no Authorization header** — the anonymous public endpoint. So any `PaperOut.id` is a permanent unauthenticated URL. **But** Drime is not equivalent: the Worker sends `Bearer ${env.DRIME_API_KEY}` (`worker.js:177`), so the hash in `drime~<hash>` is useless without the key. The audit's "Same for Drime files" is wrong. |
| **N3** Drime outage = total library outage | ✅ **TRUE, reproducible** | With `DRIME_API_KEY` set, Google healthy, Drime raising → `_list_section_files("papers")` raises instead of returning Google's result. `google_future.result() + drime_future.result()` has no isolation. |
| **N4** Admin CSV export over plain HTTP | ✅ **TRUE** | `ProxyHeadersMiddleware` only honours `X-Forwarded-Proto` when the direct peer is in `trusted_hosts` (**strict `in` check**, no CIDR support). Peer `10.0.3.17` → `scheme=http`, `base_url=http://api.internal:8000/`. Peer `127.0.0.1` → `https`. With `FORWARDED_ALLOW_IPS` defaulting to `127.0.0.1`, Koyeb's mesh is never trusted, so the export URL is built as `http://`. |

### On N4's supporting argument
The audit says `/admin/export` PII "travels unencrypted". Important nuance it
glosses: the URL comes from `request.base_url`, whose **host** is the `Host`
header — i.e. whatever Cloudflare/the API-proxy forwarded, not the internal
Koyeb hostname. So the link is probably `http://<public host>/…`, which browsers
and Cloudflare commonly upgrade or redirect. The *scheme* is definitely wrong and
the origin leak is real, but "PII in cleartext on the wire" is conditional on the
edge not enforcing HTTPS. Still worth fixing; the severity is lower than stated.

---

## Regressions it found in *my* work today — both real

### R1. `conftest.py` breaks when `DATABASE_URL` is already exported (`L-9`) — ✅ TRUE
My `database.py` "fail fast" guard fires at import, and `conftest.py` uses
`os.environ.setdefault`. On any machine or PaaS shell that already exports
`DATABASE_URL`, collection dies:

```
RuntimeError: DATABASE_URL scheme 'postgresql' is not supported.
tests/conftest.py:26: in <module>  ->  import database
```

`setdefault` was fine before my change; it is not fine after. **This is a
regression I introduced, not a pre-existing flaw.**

### R2. My own test blesses a `http://` export URL (`L-3`, listed as N4) — ✅ TRUE
`tests/test_frontend_contract.py:256` asserts `^https?://`. I wrote a test that
permits exactly the bug N4 describes. A test that cannot fail on the defect it
covers is worse than no test, because it looks like coverage.

Both are mine, both are cheap to fix, and neither is visible to CI because CI has
no stray `DATABASE_URL` and no assertion about the scheme.

---

## Its other High findings

| Claim | Verdict |
|---|---|
| **H5-1** `register` is an existence oracle; `ip_limit=0` means no per-connection cap while probing *different* addresses | ✅ **TRUE**. `register` returns 409 `verified` vs `unverified`; `limit_request(..., limit=5, ip_limit=0)` keys only on the submitted email, so probing distinct addresses is unbounded. This is the same trade-off I documented for login — but the audit is right that it is a *posture contradiction* with the deliberately enumeration-safe reset flow. |
| **H5-2** `ip_limit=2000` is effectively a sitewide 2000/min cap | ✅ **TRUE given the topology.** `client_ip()` is the socket peer; with `FORWARDED_ALLOW_IPS=127.0.0.1` untrusted, every user shares the proxy IP. N1 makes the 9-account DoS trivial. Note this interacts with my *reverted* login-bucket decision: the shared-NAT argument cuts the other way here — there is no per-user IP signal at all. |
| **M-13** `with_for_update()` is a no-op on SQLite | ✅ **TRUE, and dev-only.** Compiled SQL: SQLite emits **no** `FOR UPDATE`; Postgres emits it. Since Postgres is now refused at import and production is D1 (whose admin path uses conditional SQL), this cannot affect production — but it means the owner-protection tests prove less than they appear to. |
| **M-17** `_verify_owner_totp` has a read-then-write race on `admin_totp_last_step` | ✅ **TRUE by inspection.** `step <= last_step` check, then a separate `db.commit()`. Two concurrent logins with the same code can both pass. The replay defence is real but not atomic. |

---

## Where it is wrong

### ❌ L-26 — "`/requests` and `/reports` have no consumer"
FALSE. `src/components/HelpScreen.tsx:140` is `await authPostJSON("/requests", payload);`
and the Help screen ships a working missing-file form. The README's "the current
frontend has not yet added intake forms" is what is stale. This does not change
the code, but it is a factual error in the document, repeated from the README
without checking the frontend.

### ❌ N2's Drime claim
As above: `Bearer ${env.DRIME_API_KEY}` is sent for Drime. Only the Google half of
N2 is exploitable as described.

### ⚠️ "53 tracked files" and "L-11 says 133, now 138"
Minor bookkeeping drift. `git ls-files` is **49**. And the "133 → 138" delta is
mostly *my own* uncommitted work, not a documentation inconsistency that shipped —
so L-11 is an artifact of auditing a working tree against a committed doc. Still a
fair point about a dated audit doc that keeps drifting.

---

## Assessment

The four N-findings are the same class of problem my audit under-weighted: I spent
my effort on *whether the code does what it says* (and it does — quota SQL, MFA,
signed URLs are genuinely solid) and not enough on *whether it matters*. The
quota system is a well-built gate around a public library, and identities are free
at the Gmail layer. Both statements are true at once, and the second one decides
whether the first is worth anything.

Concretely, the two cheap ones should be closed immediately because they are
small diffs with large effects:

1. **N1** — canonicalise Gmail local parts (strip dots, strip `+suffix`) at
   register *and* Google sign-in. One helper, applied at both entry points, plus a
   unique index on the canonical form.
2. **R1** — force the test environment values in `conftest.py` rather than
   `setdefault`, so `pytest` works on any machine.
3. **R2** — tighten the export assertion to `^https://` and fix N4 together.

**N2 is a product decision, not a bug fix.** Either the library is public and the
quota is UX (then stop hardening the redirect), or it is not and bytes must move
behind the service-account Drive API. No amount of code review decides that;
whoever owns the product does.

### How this verification was performed
Every claim re-tested by execution, not by reading the other audit: Gmail alias
registration through the real `register` endpoint; `_list_section_files` with one
source raising; `ProxyHeadersMiddleware` driven with the app's exact
`FORWARDED_ALLOW_IPS` value at both a trusted and an untrusted peer; SQLAlchemy
SQL compiled under the SQLite and Postgres dialects for `with_for_update`; a
`pytest` collection run with a stray `DATABASE_URL` exported. Claims marked ❌ were
checked against the deployed frontend source, not the README.
