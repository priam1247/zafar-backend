# Library folder structure (the contract the app reads)

The backend does not discover sections by ID. It looks up **five folder names,
by exact name, directly beneath the root folder**, on every section request
(`routers/drive.py`, `SECTION_FOLDERS`). Rename one and that section returns
`404 section_unknown` — or, if Drime is also configured, an empty list.

**Root:** `DRIVE_ROOT_FOLDER_ID` = `1sldWsn1yN-bwKKh8jjfoPyk8kYqxhPeF` ("troy website")

The service account in `GOOGLE_SERVICE_ACCOUNT_JSON` must be a **Viewer** on that
root folder. A root it cannot see lists fine and resolves every section to
nothing, which is why `GET /drive/health` reports `missing_sections`.

---

## The tree as it exists today

```
troy website ....................................... 1sldWsn1yN-bwKKh8jjfoPyk8kYqxhPeF
│
├── Past Papers .................................... 1qlx2Sa4dSG6cwI2oyWEm86MgdsbKdKEw
│   ├── JCE Mock ................................... 1h1_lzCTcFNdrFfpH_0itxG-6rSegOaYd
│   ├── MSCE Mock .................................. 18fsM0sAthy-XAyfRwViRv0lG3_a9hos5
│   ├── JCE Maneb .................................. 1yHUCcwSlVqA9NEPGfegESULgoFRzPQJ-
│   └── MSCE Maneb ................................. 1WWzTs4o0t_2MXzgVXCUI01mbHy9SlAua
│
├── Marking Keys ................................... 1is6xiDFWpEqct6ujaTPHoss-5zPJp5ry
│   ├── JCE Mock Exams ............................. 1i39-S4CzHmdPrGbtnHilNohdLy6YC9SG
│   ├── MK MSCE Mock ............................... 1XI511w0nCRw50sTCHUDNbs37OMlDwyE2
│   ├── MSCE Maneb ................................. 16s9G_wTXha9IbVi5KhBPxh1JdHcCW-dd
│   └── MK JCE ..................................... 1wcXI_ushEPppwMvoRL9NHF_QSeOLxd-z
│
├── Notes .......................................... 1TA1JjMF8ikFQwbnD2XnFvl81IbceCgjh
│   ├── Additional Mathematics ..................... 1G9v-zt2EaG7MEyew-8EH3SwKbGXjDtJr
│   ├── Mathematics ................................ 15GNI-eyuYlqio07-g-zMB4PcB4aNuugJ
│   ├── Bible Knowledge ............................ 1oGOviSoe6HkdAC2wkEH8-H9xCofJwR-H
│   ├── Biology .................................... 1uyJuggMHIS-8kbyWeAwQ-P7EOVLeyGGZ
│   ├── Physics .................................... 17iiLO3j_RMay9UiWsgTFVAnnW4GTxYeQ
│   ├── History .................................... 1_zxapitTfC8vKG5za9IwP0sLeeeAsJNf
│   ├── Geography .................................. 1SjGQuvSe20DSztiVywJlCRLhdvgAs-HU
│   ├── English .................................... 1qbooptdcWC0ICqihy8zv63-OaJd6-fX3
│   ├── Chichewa ................................... 1opI8JWFqW-EMgAJCiSw_p_GI-wi_LgP8
│   ├── Agriculture ................................ 1WRlJ_XQoz2YEWLXKSMCUIefUJC_j8Y9B
│   ├── Chemistry .................................. 1JmxzbpB6P1rZWTW4unNUWn6suatrzN_-
│   ├── Home Economics ............................. 10KJuTxKnCWOFvJukmVcP95-g7VMQRxN9
│   ├── French ..................................... 1lv2zkpfcvx0SKW-XI302FB_SW-dKUhjF
│   ├── Computer ................................... 1H0Zh9RMHbO3PUMrT6jmWiHWnPjofEy2U
│   └── Social & Life Skills ....................... 1psQBMF-vChCtW9HljLe-m95GvBWwm2V2
│
├── Books .......................................... 1AyPlI63occk6tv3_KO-NiDO9_oiOjb0P
│   ├── Form 1 ..................................... 1UUScqmB75yy83VNLjajtjoD6EiCsXWyP
│   ├── Form 2 ..................................... 115HN4JDAnFf9u28yDCTqnwYFKuyJt7FB
│   ├── Form 3 ..................................... 1s-OIEkNHOiOsuBUkO2dsPIBzArjxJw-1
│   └── Form 4 ..................................... 1Kx1SEPOoo8z5fBjQzX7QUKZF92MssGOI
│
└── Primary ........................................ 14I_-rYWJJQTZ4Ei1jpgxwKnOeKXKsSKO
    └── PSLC Maneb ................................. 1LiPYKmYn1xFtTyi3PKCcbmTAKzJ3cPcB
```

All five section names resolve, so nothing is missing at the top level.

---

## How the app interprets this tree

| Behaviour | Consequence for how you file documents |
|---|---|
| Section = one of the five names under the root | Files outside these five folders are never shown. |
| A file's **category** is its **immediate parent** folder | That name becomes a filter chip. `Past Papers/MSCE Maneb/x.pdf` → chip "MSCE Maneb". |
| Nesting is allowed to `DRIVE_MAX_DEPTH` (6) | Deeper than that, descendants are logged and omitted. |
| Only `application/pdf` is listed | `.docx`, `.xlsx`, and folders holding only those never appear. |
| Files at a section root get `category = None` | They appear with no usable chip; usually want moving into a subfolder. |
| `Primary` shares the Papers quota | `SECTION_QUOTA_CATEGORY` maps `primary → paper`: a second shelf, not a second allowance. |
| Title order is server-side | `GET /drive/papers` sorts **before** slicing `offset`, so pages are stable. Letters A–Z come first, digit/symbol/hash names last, numeric runs compare as numbers (`Paper 2` before `Paper 10`). `?sort=name-asc\|name-desc\|size-desc\|size-asc` matches the frontend's comparator exactly. |
| Drime files at its section root get `category = None` | Same rule as Google: only files inside a *subfolder* get a chip. |
| Drime titles prefer `display_name` → `original_name` → `name` | If Drime shows hash names, the fix is in Drime (rename the file), not here. |

---

## Known rough edges in the current tree

- **`MSCE Mock` is flat.** One folder holds the mock papers with no subject split,
  so every file's chip is "MSCE Mock" and the filter cannot separate subjects. It
  is also the largest single folder, so it dominates the cost of the shared
  `library_index()` walk used by report and download lookups. Splitting it into
  subject subfolders (`MSCE Mock/Mathematics/`, `.../Biology/`, ...) fixes both.
  (Ordering does *not* depend on this any more: `GET /drive/papers` sorts
  server-side before paginating — see below.)
- **Loose files at section roots.** `Notes/` (11), `Books/` (2) and `Primary/` (1)
  hold files directly at the section root. The PDFs among them appear without a
  category chip; the `.docx`/`.xlsx` ones (cover pages, graph paper, syllabus,
  `Term 1 Exam.xlsx`) are invisible to the site. Move admin documents into a
  subfolder such as `_Admin/`.
- **Four empty folders.** `Notes/Home Economics`, `Notes/French`,
  `Notes/Computer` and `Primary/PSLC Maneb` exist but hold no files, so those
  chips never appear. Harmless; add content or drop them.
- **Two folders named `MSCE Maneb`** (`Marking Keys/` and `Past Papers/`). This is
  not a conflict: each is resolved inside its own section root.

---

## Changing the root

1. Share the new folder with the service account as Viewer.
2. Set `DRIVE_ROOT_FOLDER_ID` in the deployment (Koyeb secret or environment).
3. Reload and check `GET /drive/health`. It must report `"missing_sections": []`
   and `sections_found: 5`. Anything else means a name in the tree does not match
   the contract above.
4. The tree is cached in-process for `DRIVE_CACHE_TTL_SECONDS` (6 hours). An
   expired-but-recent cache is served while it refreshes in the background, so
   after a root change the first requests may still show the old library for a
   few minutes, or until the process restarts.
