# Auto-deploy the panel downloader from GitHub

Pushing a change under `panel_downloader/` to `main` uploads it to the
X Systems server (`studymalawi`, CA-Node-3) over SFTP and — when configured —
restarts the server through the panel API. Workflow:
`.github/workflows/deploy-panel.yml`.

```
push to main ──► GitHub Actions ──SFTP──► /panel_downloader/ on the server
                                  panel API ──► restart ──► new code live
```

## One-time setup (about 3 minutes)

All values go into the **GitHub repository's** settings — never into chat,
never into a file in this repo.

`github.com/priam1247/zafar-backend` → **Settings → Secrets and variables →
Actions**:

### Secret (required)

| Name | Value |
| --- | --- |
| `PANEL_SFTP_PASSWORD` | Your X Systems **panel account password** (the one you log in with). SFTP on this panel authenticates with the account password. |

### Optional, for automatic restart after each deploy

Without these, files upload but the running gunicorn keeps serving the old
code until you press **Restart** on the server page. With them, deploys are
fully hands-free.

| Kind | Name | Value |
| --- | --- | --- |
| Secret | `PANEL_API_KEY` | Panel → **API Keys** (left sidebar) → create a key with server power permission. Copy it once; the panel shows it only at creation. |
| Variable | `PANEL_SERVER_UUID` | Your server UUID, shown under the server's **Debug Information** (e.g. `7036c7ed-…`). Add it under **Variables** (not Secrets) — the workflow checks the variable first, then a same-named secret, so either works. |

### Optional overrides (Variables tab)

SFTP host/port/user already default to this server
(`ca2.xsystemshosting.com:2022`, user `kunsa_155073.7036c7ed`). Only touch
these if the node changes:

| Variable | Default |
| --- | --- |
| `PANEL_SFTP_HOST` | `ca2.xsystemshosting.com` |
| `PANEL_SFTP_PORT` | `2022` |
| `PANEL_SFTP_USER` | `kunsa_155073.7036c7ed` |
| `PANEL_REMOTE_DIR` | `.` — the flat layout this server actually uses (files in the server root). Set to `panel_downloader` only if the server is moved to the folder layout |
| `PANEL_BASE_URL` | `https://panel.xsystemshosting.com` |

## What the deploy does — and deliberately does not do

- Uploads `panel_downloader/**` to the server root on the server (this
server uses the flat layout — `service.py`, `wsgi.py`, `run.py` and `.env`
sit in the root, not in a `panel_downloader/` folder)
  (add/update only, **no deletions**).
- **Never uploads `.env`.** Your server `.env` (real `STREAM_DL_SECRET`,
  `CLAIM_URL`, `DRIME_API_KEY`) is excluded by the workflow, so deploys
  cannot wipe it. Editing secrets stays a manual SFTP/file-manager job.
- Skips `__pycache__/` and `.venv/`.
- Restarts the server via the panel API **only if** `PANEL_API_KEY` and
  `PANEL_SERVER_UUID` are both set. If the panel's API shape ever differs,
  that step warns but the upload still counts as deployed — restart by hand.
- Until `PANEL_SFTP_PASSWORD` exists, the workflow exits green with a
  warning and uploads nothing. The first run after setup therefore does
  nothing visible; use the manual run below to prove the path.

## SSH keys (the panel's "SSH Keys" page)

Some SFTP stacks refuse plain-password auth even with the correct password
(the deploy log then says `SFTP authentication failed`). The fix is key
auth, which the deploy script tries first when configured:

1. On your own computer: `ssh-keygen -t ed25519 -f panel_deploy` (no
   passphrase — GitHub Actions cannot type one).
2. Paste the contents of **`panel_deploy.pub`** (the public half) into the
   panel's **SSH Keys → Add SSH Key** page (your screenshot).
3. Paste the contents of **`panel_deploy`** (the private half) into the
   GitHub secret **`PANEL_SSH_PRIVATE_KEY`**. Nowhere else — never commit
   it, never send it to anyone, including this chat.
4. Re-run the workflow. The log should say
   `Authenticated via SSH key (PANEL_SSH_PRIVATE_KEY).`

On failure the script also prints the auth methods the server itself
reports — if it lists only `publickey`, password auth will never work and
the key route above is required. You can also sanity-check credentials
first with any SFTP client (FileZilla/WinSCP) against
`ca2.xsystemshosting.com:2022`.

## Try it / verify

1. Repo → **Actions → deploy panel downloader → Run workflow** (on `main`).
2. Green run = uploaded. With the API key set, the server restarts itself
   seconds later; without it, press **Restart** on the server page once.
3. Check the service is the new code:
   ```bash
   curl https://study.xsystemsdomains.xyz/healthz
   # {"status":"ok","source":"drime"}
   ```
4. From then on, every merge touching `panel_downloader/` deploys itself.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Run ends with the "skipping panel deploy" warning | `PANEL_SFTP_PASSWORD` secret not set (or set under the wrong name). |
| `SFTP authentication failed` | The script already tries password **and** keyboard-interactive (some servers accept only the latter, even when the panel web login works). If it still fails, the log line lists the auth methods the server accepts — if only `publickey`, use SSH keys below. |
| Uploads land but site serves old code | No `PANEL_API_KEY`/`PANEL_SERVER_UUID`, so no restart happened. Press Restart once, or add both settings. |
| Files in the wrong place (`gunicorn: Failed to find application`) | `PANEL_REMOTE_DIR` disagrees with your startup command. Flat (current) ⇒ `.` + startup `python run.py`; folder layout ⇒ `panel_downloader` + startup `python panel_downloader/run.py`. |
| `.env` secrets lost after a deploy | Should be impossible (excluded). If it happened, restore `.env` via the panel file manager — values are in Koyeb/Worker config, see `panel_downloader/env.example`. |

## Rollback

Deploys only add/update files. To roll back: revert the offending commit on
`main` (or re-run the workflow from an older `main`), and restart the server.
The server `.env` is untouched by deploys, so a rollback never needs secret
changes.
