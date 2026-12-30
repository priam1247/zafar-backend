# Drime Cloud library source

Drime is the only library source. Every section (Papers, Primary, Books,
Notes, Marking Keys) is listed from **two Drime accounts** and merged;
Google Drive is no longer read anywhere.

## The two accounts

| | `drime` (first account) | `drime2` (second account) |
|---|---|---|
| Owner | Priam Zafar | Priam Chioko |
| Root folder | **troy website** (`1476647325`) | **secondary school BOOKS** (`1016158780`) |
| Sections inside | Primary, Past Papers, Notes, Marking Keys, Books | Primary, Mock, MANEB, Books, Notes |
| Marking keys | own Marking Keys root (MSCE/JCE subfolders) | none at root; marking-looking folders under Mock/MANEB are picked up |

Account 2 ("troy website") is the one that replaced Google Drive; account 1
("secondary school BOOKS") is the flat, long-running layout the panel
downloader has always fetched from. Its subfolders are shallower —
MSCE/JCE live inside Past Papers in account 2, while Mock and MANEB are
section roots themselves in account 1.

Section roots are matched by folder name (`DRIME_*_FOLDER_NAMES` /
`DRIME2_*_FOLDER_NAMES`). A file's category is its parent folder under the
section root (`MSCE Maneb`, `Form 4`, `Mathematics`, ...); files directly
in a section root have no category. The same file uploaded to both
accounts appears once in a listing.

## Deployment configuration

Koyeb variables. Defaults in `config.py` / `.env.example` already describe
both accounts; override only if an account changes:

```text
# Account 1: troy website (Priam Zafar)
DRIME_API_KEY=<...>
DRIME_ROOT_FOLDER_ID=1476647325
DRIME_PAPERS_FOLDER_NAMES=Past Papers
DRIME_PRIMARY_FOLDER_NAMES=Primary
DRIME_BOOKS_FOLDER_NAMES=Books
DRIME_NOTES_FOLDER_NAMES=Notes
DRIME_MARKING_KEYS_FOLDER_NAMES=Marking Keys,Marking Schemes

# Account 2: secondary school BOOKS (Priam Chioko). Empty key disables it.
DRIME2_API_KEY=<...>
DRIME2_ROOT_FOLDER_ID=1016158780
DRIME2_PAPERS_FOLDER_NAMES=Mock,MANEB
DRIME2_PRIMARY_FOLDER_NAMES=Primary
DRIME2_BOOKS_FOLDER_NAMES=Books
DRIME2_NOTES_FOLDER_NAMES=Notes
DRIME2_MARKING_KEYS_FOLDER_NAMES=Marking Keys,Marking Schemes

DRIME_API_URL=https://app.drime.cloud/api/v1
DRIME_WORKSPACE_ID=0
DRIME_PROXY_BASE_URL=<download Worker base URL>
```

If Koyeb still carries `DRIME_ROOT_FOLDER_ID=1016158780` /
`DRIME_PAPERS_FOLDER_NAMES=Mock,MANEB` from the old single-account setup,
those now describe account 2 — move them to the `DRIME2_` names (or delete
them and set `DRIME2_API_KEY`), or account 1 will probe the wrong root.
Environment values override the defaults. Never expose either key to the
frontend or place it in a public repo.

## Downloads & thumbnails

The backend lists with each account's own key. Download links are minted
as signed `/dl/drime/{hash}` URLs against `DRIME_PROXY_BASE_URL` (the
download Worker), which proxies them unchanged to the panel downloader.
The panel tries its accounts in order — `DRIME_API_KEY` first (its
long-standing "secondary school BOOKS" key), then `DRIME2_API_KEY` (the
"troy website" key) — because a link carries only the hash and each
account answers only for its own files. Thumbnails do the same from the
backend, preferring the key of the account the listing tagged the file
with. Note the key numbering is per-service: the backend's `DRIME_API_KEY`
is the troy website account, the panel's `DRIME_API_KEY` is secondary
school BOOKS. Both try both keys, so only the order differs.

## Diagnosing a layout mismatch

`GET /drive/health` probes every configured account at its root, lists the
folder names found under each, and reports any section in
`missing_sections` whose mapped folder name is absent from **both**
accounts' roots. If a section looks empty on the site, check there first.
