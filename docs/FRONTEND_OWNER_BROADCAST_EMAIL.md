# Frontend spec: owner-page email announcement (broadcast)

Everything the frontend must build so the owner can send announcement
emails ("downloads are fixed", "new book added", …) to all users from the
owner page. The backend is done and merged; this doc is the contract.

- Backend repo: https://github.com/priam1247/zafar-backend
- Backend base URL (production): `https://bloody-brigitta-ahzafar-de9b1709.koyeb.app`
- Backend changes: PR #70 (branded sender name), PR #71 (broadcast endpoint),
  PR #72 (image upload + library-file announcements)
- API summary: [`ADMIN_API.md`](ADMIN_API.md)

## TL;DR contract

```
POST /admin/broadcast-image        multipart, field "file"  -> {id, filename, content_type, size_bytes}
GET  /admin/broadcast-image/{id}   owner auth               -> image bytes (preview)
POST /admin/email-broadcast        JSON {subject, body, image_id?, file_id?}
                                   -> {recipients, sent, failed, deferred}
```

All three are **owner-only** and use the same authenticated fetch helper +
MFA-verified owner session the rest of the owner page already uses. Errors
come back as JSON `{"detail": "..."}` with a machine-readable `X-Error-Code`
response header — read the header for the code, `detail` for the message
(same pattern as the existing admin calls).

## UI to build (owner page, new "Email announcement" section)

1. **Subject** — text input, required, max 150 characters, single line.
2. **Message** — textarea, required, max 10,000 characters, plain text
   (blank line = new paragraph). No HTML support; the server renders it.
3. **Image (optional)** — file picker accepting
   `image/png,image/jpeg,image/gif,image/webp`, max 1 MB.
   - On select, upload **immediately** (step 1 below), then show a preview
     with a remove (✕) button. Preview must be fetched as a blob (see
     "Preview gotcha").
   - Show the server's error message inline if the upload is rejected
     (too large / not a real image).
4. **Announce a library file (optional)** — a picker over files the page
   already lists (papers/books/notes/… sections the student pages use;
   you need each file's `id`). Selecting one passes `file_id`. Leave empty
   for a text-only announcement.
5. **Send button** — opens a confirm dialog first:
   > "Send this email to all active users? This cannot be undone."
   While sending, disable the button and show progress text
   ("Sending… this can take a minute on a large user list"). **Do not
   auto-retry on timeout** — the mail may already be going out, and a
   retry would duplicate it.
6. **Result banner** — show the returned counts in plain words, e.g.
   "Sent to 214 users · 3 failed · 0 held back". If `deferred > 0`, warn
   that the rest were held back by today's sending limit (see limits).

## Endpoint details

### 1. Upload image — `POST /admin/broadcast-image`

- `Content-Type: multipart/form-data`, single file field named **`file`**.
- Rules enforced server-side (frontend checks are only for UX):
  PNG/JPEG/GIF/WebP, **≤ 1,000,000 bytes**, real image bytes (magic-byte
  sniffed — renaming a `.exe` to `.png` is rejected). Only this route has
  a raised request-body ceiling (1.1 MB); the app's normal 64 KB cap is
  unchanged everywhere else, so don't route uploads through other endpoints.
- `200` →
  ```json
  {"id": 7, "filename": "cover.png", "content_type": "image/png", "size_bytes": 812340}
  ```
  Keep the `id`; pass it as `image_id` when sending.
- Errors: `413` + `X-Error-Code: image_too_large` ·
  `422` + `invalid_image` · `403` + `admin_forbidden`.

### 2. Preview image — `GET /admin/broadcast-image/{id}`

Returns the stored bytes with the right `Content-Type`
(`Content-Disposition: inline`, cacheable privately for 1 h).
`404` + `broadcast_image_missing` if the id doesn't exist.

> **Preview gotcha:** an `<img src="…/admin/broadcast-image/7">` will **not**
> send the `Authorization` header, so it will 401. Fetch it like any other
> authenticated call, turn the response into a blob URL, and use that as
> the `src` (revoke the object URL when the selection changes):
>
> ```js
> const res = await apiFetch(`/admin/broadcast-image/${id}`); // existing helper
> const url = URL.createObjectURL(await res.blob());
> img.src = url;
> ```

### 3. Send announcement — `POST /admin/email-broadcast`

Request JSON:

```json
{
  "subject": "New book added",
  "body": "Hello everyone,\n\nGood news — Biology 2023 revision notes are now in the library…",
  "image_id": 7,
  "file_id": "1AbC…DriveFileId…"
}
```

| Field      | Required | Rules                                                        |
|------------|----------|--------------------------------------------------------------|
| `subject`  | yes      | 1–150 chars after trim, **single line** (no `\n`)            |
| `body`     | yes      | 1–10,000 chars after trim, plain text                        |
| `image_id` | no       | positive integer from the upload endpoint                    |
| `file_id`  | no       | library file id, max 256 chars                               |

`200` response:

```json
{"recipients": 217, "sent": 214, "failed": 3, "deferred": 0}
```

Errors (nothing is sent when these happen):

| Status | `X-Error-Code`              | Meaning                                   |
|--------|-----------------------------|-------------------------------------------|
| 403    | `admin_forbidden`           | not an owner / MFA session missing        |
| 404    | `broadcast_image_missing`   | `image_id` doesn't exist                  |
| 404    | `broadcast_file_missing`    | `file_id` not found in the library        |
| 422    | (validation)                | empty subject/body, multi-line subject…   |

### Behaviour the UI should reflect

- **Recipients:** every account with an email address that is not
  suspended, **excluding the sender**. Nobody opts in/out; there is no
  per-user tracking and no unsubscribe needed for these account mails.
- **From:** `Study Malawi <the service Gmail>` — set server-side (PR #70);
  the frontend never sends mail itself.
- **`file_id`:** the server appends
  `New in the library: <file name> (<Section>)` to your message and, for
  PDF files, embeds the file's rendered first page as the email image.
  If both `image_id` and `file_id` are given, the **uploaded image wins**
  for the picture; the "New in the library" line still appears.
  Non-PDF files get the line only, no automatic picture.
- **`image_id`:** the image appears at the top of the email (max-width
  600 px). Recipients without HTML see the plain-text version.

## Limits & pitfalls (show these to the owner in the UI where noted)

- **500 emails/day total** across *all* app mail (signup codes, password
  resets, announcements) — a Gmail ceiling the backend mirrors. When it's
  exhausted mid-send, the batch stops and the rest come back as
  `deferred`. Show the "held back by today's sending limit" warning when
  `deferred > 0`.
- **No undo / no tracking:** once sent, it cannot be recalled, and the
  backend doesn't record who got it. Re-sending tomorrow re-mails
  *everyone*, including people who already received it — the confirm
  dialog should say so.
- **Sending is sequential** (one SMTP session): hundreds of recipients
  take tens of seconds. Keep the spinner, disable the button, no retry.
- **Image ≤ 1 MB**, PNG/JPEG/GIF/WebP only, checked by content not
  filename.

## Suggested copy (optional placeholder)

> **Subject:** Downloads are fixed!
>
> **Body:** Hello everyone,
>
> Good news — downloading past papers, books and notes on Study Malawi is
> working again. Sorry for the long wait, and thank you for your patience.
>
> If a download still fails for you, please report it in the app.
>
> — Study Malawi

## Frontend checklist

- [ ] "Email announcement" section on the owner page: subject, body,
      optional image picker, optional library-file picker.
- [ ] Image picker uploads on select (`POST /admin/broadcast-image`,
      field `file`), shows blob-URL preview, remove button, inline
      upload errors (413/422 messages).
- [ ] Library-file picker passes the selected file's `id` as `file_id`;
      clearable.
- [ ] Confirm dialog (irreversible, mails all active users, duplicates
      warning) before sending.
- [ ] Send via `POST /admin/email-broadcast`; disable while pending; no
      automatic retry on timeout.
- [ ] Result banner from `{recipients, sent, failed, deferred}` with the
      deferred-limit warning; errors shown from `detail` /
      `X-Error-Code` (incl. the two 404s).

## Backend reference (files that implement this)

Repo root: https://github.com/priam1247/zafar-backend

| File | What to look at |
|------|-----------------|
| `routers/admin.py` | `BroadcastBody`, `upload_broadcast_image`, `get_broadcast_image`, `broadcast_email` (search these names) |
| `email_utils.py` | `send_broadcast`, `_broadcast_message`, `FROM_DISPLAY_NAME` |
| `models.py` | `BroadcastImage` table (base64 storage) |
| `main.py` | `RequestSizeLimitMiddleware`, `MAX_IMAGE_UPLOAD_BODY_BYTES` |
| `tests/test_admin_api.py` | broadcast/image/file-announcement endpoint tests |
| `tests/test_remaining_hardening.py` | mail-building + daily-ceiling tests |
| `docs/ADMIN_API.md` | route-scope bullet for all of the above |
