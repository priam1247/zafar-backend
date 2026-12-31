# Auto-deploy the panel downloader from GitHub (panel API upload)

Pushing a change under `panel_downloader/` to `main` uploads it to the
X Systems server (`studymalawi`, CA-Node-3) through the panel's HTTPS file
API, verifies every file byte-for-byte, then restarts the server through
the panel API so the new code goes live. Workflow:
`.github/workflows/deploy-panel.yml`, uploader: `scripts/deploy_panel_api.py`.

```text
push to main ──► GitHub Actions ──panel API (HTTPS)──► files on the server
                                  panel API ──► restart ──► new code live
```

> Why API upload and not SFTP? SFTP data transfers to this node stall from
> GitHub Actions (observed live: auth succeeds, transfer truncates and
> hangs). The HTTPS API path is what the panel's own web file manager uses,
> so it is the most supported route there is. `scripts/deploy_panel.py`
> (the old SFTP uploader) is kept only because `deploy_panel_api.py` reuses
> its tested file selection, and as a manual fallback.

## One-time setup (about 3 minutes)

All values go into the **GitHub repository's** settings — never into chat,
never into a file in this repo.

`github.com/priam1247/zafar-backend` → **Settings → Secrets and variables →
Actions**:

### Secret (required)

| Name | Value |
| --- | --- |
| `PANEL_API_KEY` | A **client** API key (starts `ptlc_…`): Panel → **API Keys** → create one. Copy it once; the panel shows it only at creation. It needs permission to read/write this server's files and to restart it — for a subuser key, grant `file.read`, `file.create`, `file.update`, `control.restart`. An application/admin key (`ptla_…`) will be rejected on these routes. |

### Variable (required)

| Kind | Name | Value |
| --- | --- | --- |
| Variable | `PANEL_SERVER_UUID` | Your server UUID, shown under the server's **Debug Information** (e.g. `7036c7ed-…`). Add it under **Variables** (not Secrets) — the workflow checks the variable first, then a same-named secret, so either works. |

### Optional overrides (Variables tab)

| Variable | Default | Notes |
| --- | --- | --- |
| `PANEL_BASE_URL` | `https://panel.xsystemshosting.com` | Only touch if the panel domain moves. |
| `PANEL_REMOTE_DIR` | `.` | The flat layout this server actually uses (files in the server root). Set to `panel_downloader` only if the server is moved to the folder layout. |
| `PANEL_DAEMON_TYPE` | *(auto-detected)* | `wings`, `elytra`, or `calagopus`. Leave unset: the script reads the type from the server (`meta.daemonType`) and exports it for the restart step. Set it only if auto-detection picks wrong. |

The old SFTP settings (`PANEL_SFTP_PASSWORD`, `PANEL_SSH_PRIVATE_KEY`) are
**no longer used by the workflow** and can be deleted from GitHub at your
leisure — deleting them changes nothing.

## What the deploy does — and deliberately does not do

Trigger: pushes to `main` touching `panel_downloader/**`,
`scripts/deploy_panel.py`, `scripts/deploy_panel_api.py`, or the workflow
itself (plus manual **Run workflow**). Deploys queue rather than overlap
(two uploads racing could leave a mix of old and new files), and the job
times out after 8 minutes.

1. **Resolve the daemon type.** Hydrodactyl (the panel fork X Systems runs)
   serves daemon-backed routes under a typed prefix:
   `/api/client/servers/{wings|elytra|calagopus}/{uuid}/files/*`. The
   untyped upstream-Pterodactyl path answers 404 route-not-found for every
   file route — that exact error is what the first API runs hit. The script
   honours `PANEL_DAEMON_TYPE` when set, else asks the generic
   `GET /servers/{uuid}` for `meta.daemonType`, else assumes `wings`. The
   resolved type is exported via `$GITHUB_ENV` so the restart step uses the
   same prefix.
2. **Preflight probe.** `GET files/list` under the typed prefix proves the
   key + UUID + daemon type line up before any file is attempted. A failed
   probe is a `::warning::`, not fatal — the transports still report their
   own verdicts per file.
3. **Upload each file, negotiating transports in order:**
   1. *Signed upload* — `GET files/upload` mints a one-time Wings URL; the
      file is POSTed there as multipart (`files` field). This is the flow
      the panel web UI itself uses. The panel API key is deliberately **not**
      sent on this hop — Wings authenticates the signed token in the URL.
   2. *Raw write* — `POST files/write` with the body as the file content.
   3. *Legacy multipart* — straight POST to `files/upload` (older panels).
4. **Verify every file.** Whichever transport wrote it, the script reads it
   back (`GET files/contents`) and compares byte-for-byte. A mismatch (or
   404) falls through to the next transport; if none lands, the deploy
   fails naming every attempt. Per-transport failures print as single-line
   `::warning::` annotations, so the full story is readable without
   downloading the job log.
5. **Restart the server** through the panel API (next section).

Safety rules, unchanged from the SFTP era:

- **Never uploads `.env`** (excluded at any depth). Your server `.env`
  (`STREAM_DL_SECRET`, `CLAIM_URL`, `DRIME_API_KEY`, now also
  `DRIME2_API_KEY`) survives every deploy. Editing secrets stays a manual
  panel/file-manager job.
- **Nothing is ever deleted** on the server. A deploy adds/updates files only.
- Skips `__pycache__/` and `.venv/` (selection logic lives in
  `scripts/deploy_panel.py:iter_upload_files`).

## Restarting the server

Uploading files does not restart the already-running gunicorn — it keeps
serving the old code until something restarts it. Three ways, in order of
automation:

1. **Automatic (the workflow, normal path).** After a successful,
   verified upload, the *Restart the server via the panel API* step sends::

   ```bash
   curl -fsS -X POST \
     "$PANEL_BASE_URL/api/client/servers/${PANEL_DAEMON_TYPE:-wings}/$PANEL_SERVER_UUID/power" \
     -H "Authorization: Bearer $PANEL_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"signal":"restart"}'
   ```

   `PANEL_DAEMON_TYPE` here is the value the upload script auto-detected
   and exported (falling back to `wings`). This needs the key to have
   server **power** permission (`control.restart` for subuser keys). If
   the restart call is rejected, the job fails *after* the upload — the new
   files are live on disk, just not yet running; restart by hand (below)
   and re-check `/healthz`.
2. **Manual, same API, from anywhere:**

   ```bash
   export PANEL_BASE_URL=https://panel.xsystemshosting.com
   export PANEL_API_KEY=ptlc_...            # client key
   export PANEL_SERVER_UUID=7036c7ed-...    # full server UUID
   export PANEL_DAEMON_TYPE=wings           # omit if unsure; see step 1
   curl -fsS -X POST \
     "$PANEL_BASE_URL/api/client/servers/$PANEL_DAEMON_TYPE/$PANEL_SERVER_UUID/power" \
     -H "Authorization: Bearer $PANEL_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"signal":"restart"}'
   ```

3. **Panel UI.** Press **Restart** on the server page. Always works,
   needs no API key — this is the fallback if keys/permissions are broken.

Note the power route is daemon-typed on Hydrodactyl, same as files: the
untyped `/servers/{uuid}/power` URL does not exist there.

## Manual upload (without GitHub Actions)

```bash
export PANEL_BASE_URL=https://panel.xsystemshosting.com
export PANEL_API_KEY=ptlc_...
export PANEL_SERVER_UUID=7036c7ed-...
# optional: PANEL_REMOTE_DIR=.  PANEL_DAEMON_TYPE=wings
python3 scripts/deploy_panel_api.py
```

Same probe, transports, and read-back verification as the workflow. The
script also exports the detected daemon type to `$GITHUB_ENV` when that
variable exists (Actions only); locally it just prints what it resolved.

## Try it / verify

1. Repo → **Actions → deploy panel downloader → Run workflow** (on `main`).
2. Green run, with log lines like `Panel probe OK`, one
   `written via signed upload and verified` per file, `Upload complete`,
   and the restart step passing. (Warnings are acceptable only when a
   later transport still verified — the per-file line names the transport
   that worked.)
3. Check the service is the new code:
   ```bash
   curl https://study.xsystemsdomains.xyz/healthz
   # {"status":"ok","source":"drime"}
   ```
4. From then on, every merge touching `panel_downloader/` deploys itself.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `::error::Missing config: PANEL_API_KEY, …` (exit 2) | Secret/variable not set, or set under the wrong name. `PANEL_API_KEY` must be a **Secret**; `PANEL_SERVER_UUID` a Variable (or same-named secret). |
| `HTTP 404 … route api/client/servers/***/files/write could not be found` | Wrong daemon prefix. Files/power live under `/servers/{wings\|elytra\|calagopus}/{uuid}/…` on Hydrodactyl. Leave `PANEL_DAEMON_TYPE` unset (auto-detect) unless you know the server's type; a wrong explicit value reproduces this. |
| `Panel probe failed` warning, then uploads still succeed | The `files/list` preflight was denied (often `file.read` permission) but a write transport worked and read-back verified. Fix the key's permissions to silence it. |
| `HTTP 401` / `HTTP 403` on uploads or restart | Key is wrong/revoked, is an application (`ptla_…`) instead of client (`ptlc_…`) key, or lacks permission (`file.create`/`file.update` for uploads, `control.restart` for restart) or access to this server (subuser not assigned). |
| `signed upload failed: URLError … UNEXPECTED_EOF_WHILE_READING` warning, deploy still green | Known Wings behaviour: it closes TLS without `close_notify` after accepting the upload. Tolerated by design — read-back verification decides. Only a problem if the run then fails on read-back. |
| `read-back mismatch` for every transport, exit 2 | Server copy never matches the repo copy. Check `PANEL_REMOTE_DIR` vs the server layout, and that the key can both write and read (`file.update` + `file.read`). The error line names each transport's result. |
| Uploads land but site serves old code | Restart didn't happen or was rejected (see above). Restart via option 2 or 3 under *Restarting the server*, then re-check `/healthz`. |
| Files in the wrong place (`gunicorn: Failed to find application`) | `PANEL_REMOTE_DIR` disagrees with your startup command. Flat (current) ⇒ `.` + startup `python run.py`; folder layout ⇒ `panel_downloader` + startup `python panel_downloader/run.py`. |
| `.env` secrets lost after a deploy | Should be impossible (excluded). If it happened, restore `.env` via the panel file manager — values are in Koyeb/Worker config, see `panel_downloader/env.example`. |

## Rollback

Deploys only add/update files. To roll back: revert the offending commit on
`main` (or re-run the workflow from an older `main`), which re-uploads the
previous file contents and restarts via the same API step. Files that a
bad deploy *added* (new filenames) are not deleted by a rollback — remove
those by hand if needed. The server `.env` is untouched by deploys, so a
rollback never needs secret changes.

## Tests

`tests/test_deploy_panel_api.py` exercises the uploader against a fake
panel: daemon-type auto-detection and `$GITHUB_ENV` export, configured-type
precedence, transport negotiation order, Wings TLS-EOF tolerance with
read-back fall-through, probe-failure tolerance, single-line diagnostics,
and the missing-config exit. Run with the usual `pytest` suite.
