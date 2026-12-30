# Drime Cloud library source

Drime is the only library source. Every section (Papers, Primary, Books,
Notes, Marking Keys) is listed from one Drime account through its API;
Google Drive is no longer read anywhere.

## Layout in Drime

Everything lives under a single root folder, **troy website**
(id `1476647325`, the default `DRIME_ROOT_FOLDER_ID`):

```text
troy website/
  Primary/
  Past Papers/
    MSCE Mock Exams/
    MSCE Maneb/
    JCE Mock Exams/
    JCE Maneb/
  Notes/
    Mathematics/          (one folder per subject)
    ...
  Marking Keys/
    MSCE Mock Exams/
    MSCE Maneb/
    JCE Mock Exams/
    JCE Maneb/
  Books/
    Form 1/ ... Form 4/
    (loose PDFs directly in Books/ also appear)
```

Section roots are matched by folder name (`DRIME_*_FOLDER_NAMES`):
Past Papers → papers, Primary → primary, Books → books, Notes → notes,
Marking Keys → marking-keys. A file's category is its parent folder under
the section root (`MSCE Maneb`, `Form 4`, `Mathematics`, ...); files
directly in a section root have no category.

Marking Keys are collected from the Marking Keys root (plus any
marking-scheme-looking folder under Past Papers). A marking file that lives
under Past Papers still also appears in Papers — folder names never hide
content from Papers.

## Deployment configuration

Koyeb variables. The defaults in `config.py` / `.env.example` already
describe the layout above; override only if the Drime account changes:

```text
DRIME_API_KEY=<the account's API key>
DRIME_API_URL=https://app.drime.cloud/api/v1
DRIME_ROOT_FOLDER_ID=1476647325
DRIME_WORKSPACE_ID=0
DRIME_PAPERS_FOLDER_NAMES=Past Papers
DRIME_PRIMARY_FOLDER_NAMES=Primary
DRIME_BOOKS_FOLDER_NAMES=Books
DRIME_NOTES_FOLDER_NAMES=Notes
DRIME_MARKING_KEYS_FOLDER_NAMES=Marking Keys,Marking Schemes
DRIME_PROXY_BASE_URL=<download Worker base URL>
```

If these were set in Koyeb for the old layout (root `1016158780`, papers
`Mock,MANEB`), update or remove them so the new defaults apply —
environment values override the defaults. Do not expose the API key to the
frontend or place it in a public repo.

## Downloads

The backend lists catalogue entries with its `DRIME_API_KEY`. Download
links are minted as signed `/dl/drime/{hash}` URLs against
`DRIME_PROXY_BASE_URL` (the download Worker in
`cloudflare-worker/download-proxy/`), which proxies them unchanged to the
panel downloader. The panel fetches the bytes with its own `DRIME_API_KEY`,
verifies the signature, and spends the allowance claim.

## Diagnosing a layout mismatch

`GET /drive/health` lists the folder names found under
`DRIME_ROOT_FOLDER_ID` and reports any section in `missing_sections` whose
mapped folder name is absent at that root. If a section looks empty on the
site, check there first.
