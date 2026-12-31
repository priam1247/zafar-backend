from types import SimpleNamespace

import pytest


def test_drime_api_lists_mapped_sections_and_nested_marking_keys(monkeypatch):
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "test-drime-key")
    monkeypatch.setattr(settings, "drime_api_url", "https://app.drime.cloud/api/v1")
    # Simulate an existing deployment still carrying the pre-split setting.
    monkeypatch.setattr(settings, "drime_papers_folder_names", "Primary,Mock,MANEB")
    monkeypatch.setattr(settings, "drime_primary_folder_names", "Primary")
    monkeypatch.setattr(settings, "drime_root_folder_id", "1016158780")
    monkeypatch.setattr(settings, "drime_workspace_id", 0)
    monkeypatch.setattr(settings, "library_cache_ttl_seconds", 60)
    drime_service.clear_cache()

    root = [
        {"id": 10, "name": "Primary", "type": "folder"},
        {"id": 20, "name": "Notes", "type": "folder"},
        {"id": 30, "name": "Mock", "type": "folder"},
        {"id": 40, "name": "MANEB", "type": "folder"},
        {"id": 50, "name": "Books", "type": "folder"},
    ]
    entries = {
        "1016158780": root,
        "10": [
            {"id": 11, "name": "Primary Paper.pdf", "type": "file", "mime": "application/pdf", "file_size": 1200, "hash": "primary_hash"},
        ],
        "20": [
            {"id": 21, "name": "Study Notes.pdf", "type": "file", "mime": "application/pdf", "file_size": 2300, "hash": "notes_hash"},
        ],
        "30": [
            {"id": 31, "name": "Mock Paper.pdf", "type": "file", "mime": "application/pdf", "file_size": 3400, "hash": "mock_hash"},
        ],
        "40": [
            {"id": 41, "name": "MSCE Paper.pdf", "type": "file", "mime": "application/pdf", "file_size": 4500, "hash": "maneb_hash"},
            {"id": 42, "name": "MANEB Marking Keys", "type": "folder"},
        ],
        "42": [
            {"id": 43, "name": "Answer Key.pdf", "type": "file", "mime": "application/pdf", "file_size": 5600, "hash": "marking_hash"},
        ],
        "50": [
            {"id": 51, "name": "Chemistry Book.pdf", "type": "file", "mime": "application/pdf", "file_size": 6700, "hash": "book_hash"},
        ],
    }
    calls = []

    def fake_get(url, headers, params, timeout):
        calls.append((url, headers, params, timeout))
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": entries.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)

    papers = drime_service.list_section_files("papers")
    # Count-endpoint calls carry no folderId; only listing calls count here.
    papers_folder_ids = {str(call[2]["folderId"]) for call in calls if "folderId" in call[2]}
    assert papers_folder_ids == {"1016158780", "30", "40", "42"}
    paper_call_count = len(calls)

    primary = drime_service.list_section_files("primary")
    primary_folder_ids = {
        str(call[2]["folderId"]) for call in calls[paper_call_count:] if "folderId" in call[2]
    }
    assert primary_folder_ids == {"1016158780", "10"}
    notes = drime_service.list_section_files("notes")
    books = drime_service.list_section_files("books")
    marking = drime_service.list_section_files("marking-keys")

    # "MANEB Marking Keys" lives under the MANEB roots, which are papers roots.
    # A mark-scheme-looking *path* must not remove a file from Papers: excluding
    # it silently hid library content behind a folder name (a folder called
    # "Biology 2023 Mark Scheme Practice" emptied its papers from the shelf).
    # It still appears under Marking Keys via the regex.
    assert {item["drime_hash"] for item in papers} == {"mock_hash", "maneb_hash", "marking_hash"}
    assert {item["drime_hash"] for item in primary} == {"primary_hash"}
    assert {item["drime_hash"] for item in notes} == {"notes_hash"}
    assert {item["drime_hash"] for item in books} == {"book_hash"}
    assert {item["drime_hash"] for item in marking} == {"marking_hash"}
    assert all(item["id"].startswith("drime~") for item in papers + primary + notes + books + marking)
    assert all(call[1]["Authorization"] == "Bearer test-drime-key" for call in calls)
    assert all(call[2]["workspaceId"] == 0 for call in calls)
    drime_service.clear_cache()


def test_drime_adapter_refuses_non_vendor_api_hosts(monkeypatch):
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "secret-key")
    monkeypatch.setattr(settings, "drime_api_url", "http://attacker.example/api/v1")
    with pytest.raises(RuntimeError, match="official HTTPS endpoint"):
        drime_service._list_children("folder-id")


def test_primary_drime_listing_shares_papers_quota_and_signed_flow(
    client, verified_user_token, monkeypatch
):
    import routers.drive as drive_router
    from config import settings
    from database import SessionLocal
    from models import DownloadLog

    monkeypatch.setattr(settings, "drime_api_key", "test-drime-key")
    monkeypatch.setattr(settings, "drime_proxy_base_url", "https://panel.example.test")
    primary_file = {
        "id": "drime~primary-paper-hash",
        "drime_hash": "primary-paper-hash",
        "source": "drime",
        "name": "Primary School Paper.pdf",
        "mimeType": "application/pdf",
        "size": "1234",
        "category": "Standard 8",
    }
    monkeypatch.setattr(
        drive_router.drime_service,
        "list_section_files",
        lambda section, _force_refresh=False: [primary_file] if section == "primary" else [],
    )
    headers = {"Authorization": f"Bearer {verified_user_token}"}

    listed = client.get("/drive/papers?section=primary", headers=headers)
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == ["drime~primary-paper-hash"]

    downloaded = client.post(
        "/drive/download/drime~primary-paper-hash?section=primary",
        headers=headers,
    )
    assert downloaded.status_code == 200
    assert "/dl/drime/primary-paper-hash?" in downloaded.json()["url"]
    # Primary shares the Papers allowance, and a ticket alone spends nothing.
    assert downloaded.json()["quota"]["papers_downloaded_today"] == 0

    from conftest import claim_ticket

    claimed = claim_ticket(client, downloaded.json(), headers)
    assert claimed.status_code == 200
    assert claimed.json()["quota"]["papers_downloaded_today"] == 1

    db = SessionLocal()
    try:
        row = db.query(DownloadLog).filter_by(file_id="drime~primary-paper-hash").one()
        assert row.category == "paper"
        assert row.confirmed is True
    finally:
        db.close()


def test_drime_prefers_a_human_title_over_the_storage_slug(monkeypatch):
    """BeDrive can put the storage slug in `name` and the title in display_name.

    That is what put `1Bp DN-1Bp DN` next to properly titled books on the shelf.
    """
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "test-key")
    monkeypatch.setattr(settings, "drime_root_folder_id", "1016158780")

    entries = {
        "1016158780": [
            {"id": "10", "name": "Books", "is_folder": True},
        ],
        "10": [
            {"name": "1Bp DN-1Bp DN", "display_name": "Agriculture Form 3.pdf",
             "hash": "h1", "mime": "application/pdf", "file_size": 10},
            {"name": "1dBRC5-1dBRC5", "original_name": "Biology Form 4.pdf",
             "hash": "h2", "mime": "application/pdf", "file_size": 10},
            {"name": "Chemistry Form 2.pdf", "hash": "h3",
             "mime": "application/pdf", "file_size": 10},
        ],
    }

    def fake_get(url, headers=None, params=None, timeout=None):
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": entries.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    names = {item["name"] for item in drime_service.list_section_files("books")}
    drime_service.clear_cache()
    assert names == {"Agriculture Form 3.pdf", "Biology Form 4.pdf", "Chemistry Form 2.pdf"}


def test_drime_files_directly_in_a_section_root_have_no_category(monkeypatch):
    """A file at the section root belongs to no subfolder, exactly like Google.

    `category = "Books"` put the section's own name into the filter chips; the
    frontend strips it as redundant and badges those rows "General" instead.
    """
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "test-key")
    monkeypatch.setattr(settings, "drime_root_folder_id", "1016158780")
    entries = {
        "1016158780": [{"id": "10", "name": "Books", "is_folder": True}],
        "10": [
            {"name": "Loose Book.pdf", "hash": "root-hash",
             "mime": "application/pdf", "file_size": 10},
            {"id": "11", "name": "Form 1", "is_folder": True},
        ],
        "11": [
            {"name": "Filed Book.pdf", "hash": "nested-hash",
             "mime": "application/pdf", "file_size": 10},
        ],
    }

    def fake_get(url, headers=None, params=None, timeout=None):
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": entries.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    by_hash = {item["drime_hash"]: item for item in drime_service.list_section_files("books")}
    drime_service.clear_cache()
    assert by_hash["root-hash"]["category"] is None
    assert by_hash["nested-hash"]["category"] == "Form 1"


def test_default_mapping_matches_troy_website_layout(monkeypatch):
    """The shipped defaults must describe the current Drime account.

    Everything lives under the "troy website" root folder, holding Primary /
    Past Papers / Notes / Marking Keys / Books; Past Papers and Marking Keys
    each hold the MSCE/JCE subfolders. No root or folder-name setting is
    overridden here on purpose: this pins the defaults, so changing the
    Drime layout without updating config fails here first.
    """
    import drime_service
    from config import settings

    assert settings.drime_root_folder_id == "1476647325"
    assert settings.drime_papers_folder_names == "Past Papers"
    monkeypatch.setattr(settings, "drime_api_key", "test-drime-key")
    drime_service.clear_cache()

    def folder(fid, name):
        return {"id": str(fid), "name": name, "type": "folder"}

    def file(name, file_hash):
        return {"name": name, "type": "file", "mime": "application/pdf",
                "file_size": 100, "hash": file_hash}

    entries = {
        # troy website (1476647325)
        "1476647325": [
            folder(1, "Primary"), folder(2, "Past Papers"), folder(3, "Notes"),
            folder(4, "Marking Keys"), folder(5, "Books"),
        ],
        "1": [file("Primary Paper.pdf", "primary-hash")],
        "2": [folder(21, "MSCE Maneb"), folder(22, "JCE Mock Exams")],
        "21": [file("MSCE Maneb Paper.pdf", "msce-maneb-hash")],
        "22": [file("JCE Mock Paper.pdf", "jce-mock-hash")],
        "3": [folder(31, "Mathematics")],
        "31": [file("Mathematics Notes.pdf", "maths-notes-hash")],
        "4": [folder(41, "MSCE Maneb")],
        "41": [file("MSCE Marking Key.pdf", "marking-hash")],
        "5": [folder(51, "Form 4"), file("Loose Book.pdf", "loose-book-hash")],
        "51": [file("Biology Form 4.pdf", "biology-hash")],
    }

    def fake_get(url, headers=None, params=None, timeout=None):
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": entries.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    try:
        papers = {i["drime_hash"]: i for i in drime_service.list_section_files("papers")}
        primary = {i["drime_hash"]: i for i in drime_service.list_section_files("primary")}
        notes = {i["drime_hash"]: i for i in drime_service.list_section_files("notes")}
        books = {i["drime_hash"]: i for i in drime_service.list_section_files("books")}
        marking = {i["drime_hash"]: i for i in drime_service.list_section_files("marking-keys")}
    finally:
        drime_service.clear_cache()

    assert set(papers) == {"msce-maneb-hash", "jce-mock-hash"}
    assert papers["msce-maneb-hash"]["category"] == "MSCE Maneb"
    assert papers["jce-mock-hash"]["category"] == "JCE Mock Exams"
    assert set(primary) == {"primary-hash"}
    assert set(notes) == {"maths-notes-hash"}
    assert notes["maths-notes-hash"]["category"] == "Mathematics"
    assert set(books) == {"biology-hash", "loose-book-hash"}
    assert books["biology-hash"]["category"] == "Form 4"
    assert books["loose-book-hash"]["category"] is None
    # Marking Keys come from the Marking Keys root, not from Past Papers.
    assert set(marking) == {"marking-hash"}
    assert "marking-hash" not in papers


def test_second_drime_account_merges_into_the_same_sections(monkeypatch):
    """Both Drime accounts serve one library: listings union across accounts.

    Account 1 ("troy website", the `drime` settings) carries Past Papers;
    account 2 ("secondary school BOOKS", the `drime2` settings) carries the
    flat Mock/MANEB layout. Neither key appears in the other account's
    routing, which the fake enforces by Authorization header.
    """
    import drime_service
    from config import settings

    # The second account's defaults describe secondary school BOOKS.
    assert settings.drime2_root_folder_id == "1016158780"
    assert settings.drime2_papers_folder_names == "Mock,MANEB"
    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(settings, "drime2_api_key", "key-secondary")
    drime_service.clear_cache()

    def folder(fid, name):
        return {"id": str(fid), "name": name, "type": "folder"}

    def file(name, file_hash):
        return {"name": name, "type": "file", "mime": "application/pdf",
                "file_size": 10, "hash": file_hash}

    troy = {
        "1476647325": [folder(2, "Past Papers"), folder(5, "Books")],
        "2": [folder(21, "MSCE Maneb")],
        "21": [file("Shared Paper.pdf", "shared-hash"), file("MSCE Paper.pdf", "troy-paper-hash")],
        "5": [file("Troy Book.pdf", "troy-book-hash")],
    }
    secondary = {
        "1016158780": [
            folder(30, "Mock"), folder(40, "MANEB"),
            folder(50, "Books"), folder(10, "Primary"),
        ],
        "30": [file("Mock Paper.pdf", "mock-hash"), file("Shared Paper.pdf", "shared-hash")],
        "40": [file("Maneb Paper.pdf", "maneb-hash")],
        "50": [folder(51, "Form 1")],
        "51": [file("Form 1 Book.pdf", "form1-hash")],
        "10": [file("Primary Paper.pdf", "primary-hash")],
    }

    def fake_get(url, headers=None, params=None, timeout=None):
        auth = (headers or {}).get("Authorization", "")
        assert auth in ("Bearer key-troy", "Bearer key-secondary")
        book = troy if auth == "Bearer key-troy" else secondary
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": book.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    try:
        papers = {i["drime_hash"]: i for i in drime_service.list_section_files("papers")}
        books = {i["drime_hash"]: i for i in drime_service.list_section_files("books")}
        primary = {i["drime_hash"]: i for i in drime_service.list_section_files("primary")}
        marking = drime_service.list_section_files("marking-keys")
    finally:
        drime_service.clear_cache()

    # Papers is the union of Past Papers (troy) and Mock+MANEB (secondary);
    # the hash uploaded to both accounts appears once, first account wins.
    assert set(papers) == {"shared-hash", "troy-paper-hash", "mock-hash", "maneb-hash"}
    assert papers["shared-hash"]["drime_account"] == "drime"
    assert papers["mock-hash"]["drime_account"] == "drime2"
    assert papers["troy-paper-hash"]["category"] == "MSCE Maneb"
    assert set(books) == {"troy-book-hash", "form1-hash"}
    assert books["form1-hash"]["category"] == "Form 1"
    assert books["form1-hash"]["drime_account"] == "drime2"
    assert set(primary) == {"primary-hash"}
    assert primary["primary-hash"]["drime_account"] == "drime2"
    # Neither account has a marking-keys folder in this fixture.
    assert marking == []


def test_listing_build_logs_each_account_with_its_file_count(monkeypatch, caplog):
    """Every listing (re)build logs one line per account with its file
    count, so the backend log shows whether both accounts listed -- a
    missing second account is the absence of its line, not a silent
    empty shelf."""
    import logging

    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(settings, "drime2_api_key", "key-secondary")
    drime_service.clear_cache()

    def folder(fid, name):
        return {"id": str(fid), "name": name, "type": "folder"}

    def file(name, file_hash):
        return {"name": name, "type": "file", "mime": "application/pdf",
                "file_size": 10, "hash": file_hash}

    troy = {
        "1476647325": [folder(2, "Past Papers")],
        "2": [file("Troy Paper.pdf", "troy-hash")],
    }
    secondary = {
        "1016158780": [folder(30, "Mock")],
        "30": [file("Mock Paper.pdf", "mock-hash"),
               file("Mock Paper 2.pdf", "mock2-hash")],
    }

    def fake_get(url, headers=None, params=None, timeout=None):
        auth = (headers or {}).get("Authorization", "")
        book = troy if auth == "Bearer key-troy" else secondary
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": book.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    try:
        with caplog.at_level(logging.INFO, logger="drime_service"):
            merged = drime_service.list_section_files("papers")
    finally:
        drime_service.clear_cache()

    assert {i["drime_hash"] for i in merged} == {"troy-hash", "mock-hash", "mock2-hash"}
    assert "account=drime (troy website) section=papers files=1" in caplog.text
    assert "account=drime2 (secondary school BOOKS) section=papers files=2" in caplog.text


def test_feed_listing_matches_direct_walk_semantics(monkeypatch):
    """Panel-feed listings must slice shelves exactly like direct walks:
    same union, dedupe (first account wins), categories and account
    tags -- and one feed fetch serves every section (poll cache)."""
    import hashlib
    import hmac

    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(settings, "drime2_api_key", "key-secondary")
    monkeypatch.setattr(settings, "download_signing_secret", "feed-secret")
    monkeypatch.setattr(settings, "panel_library_feed_url", "https://panel.example.test")
    drime_service.clear_cache()

    def raw(name, file_hash):
        return {"name": name, "hash": file_hash, "mime": "application/pdf", "file_size": 10}

    entries = [
        {"account_id": "drime", "path": ["Past Papers", "MSCE Maneb"], "entry": raw("Shared Paper.pdf", "shared-hash")},
        {"account_id": "drime", "path": ["Past Papers", "MSCE Maneb"], "entry": raw("MSCE Paper.pdf", "troy-paper-hash")},
        {"account_id": "drime", "path": ["Books"], "entry": raw("Troy Book.pdf", "troy-book-hash")},
        {"account_id": "drime2", "path": ["Mock"], "entry": raw("Mock Paper.pdf", "mock-hash")},
        {"account_id": "drime2", "path": ["Mock"], "entry": raw("Shared Paper.pdf", "shared-hash")},
        {"account_id": "drime2", "path": ["MANEB"], "entry": raw("Maneb Paper.pdf", "maneb-hash")},
        {"account_id": "drime2", "path": ["Books", "Form 1"], "entry": raw("Form 1 Book.pdf", "form1-hash")},
        {"account_id": "drime2", "path": ["Primary"], "entry": raw("Primary Paper.pdf", "primary-hash")},
        {"account_id": "drime2", "path": [], "entry": raw("Loose Root.pdf", "loose-hash")},
    ]
    payload = {
        "generated_at": 1,
        "accounts_ok": ["drime", "drime2"],
        "accounts_failed": [],
        "entries": entries,
    }
    calls: list[str] = []

    class Resp:
        status_code = 200

        def __init__(self, body):
            self._body = body

        def json(self):
            return self._body

    def fake_get(url, headers=None, params=None, timeout=None):
        calls.append(url)
        expected = hmac.new(b"feed-secret", b"panel-library-feed-v1", hashlib.sha256).hexdigest()
        assert (headers or {}).get("Authorization") == f"Bearer {expected}"
        assert url.startswith("https://panel.example.test/library.json")
        return Resp(payload)

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    try:
        papers = {i["drime_hash"]: i for i in drime_service.list_section_files("papers")}
        books = {i["drime_hash"]: i for i in drime_service.list_section_files("books")}
        primary = {i["drime_hash"]: i for i in drime_service.list_section_files("primary")}
        marking = drime_service.list_section_files("marking-keys")
    finally:
        drime_service.clear_cache()

    assert set(papers) == {"shared-hash", "troy-paper-hash", "mock-hash", "maneb-hash"}
    assert papers["shared-hash"]["drime_account"] == "drime"
    assert papers["mock-hash"]["drime_account"] == "drime2"
    assert papers["troy-paper-hash"]["category"] == "MSCE Maneb"
    assert set(books) == {"troy-book-hash", "form1-hash"}
    assert books["form1-hash"]["category"] == "Form 1"
    assert set(primary) == {"primary-hash"}
    assert marking == []
    assert all("loose-hash" not in s for s in (papers, books, primary))
    assert len(calls) == 1


def test_feed_failure_falls_back_to_direct_walk(monkeypatch):
    """Any feed failure -- unreachable panel, or a partial snapshot --
    degrades to the direct Drime walk: the feed can only ever make
    listings faster, never emptier."""
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(settings, "drime2_api_key", "key-secondary")
    monkeypatch.setattr(settings, "download_signing_secret", "feed-secret")
    monkeypatch.setattr(settings, "panel_library_feed_url", "https://panel.example.test")
    drime_service.clear_cache()

    def folder(fid, name):
        return {"id": str(fid), "name": name, "type": "folder"}

    def file(name, file_hash):
        return {"name": name, "type": "file", "mime": "application/pdf",
                "file_size": 10, "hash": file_hash}

    troy = {
        "1476647325": [folder(2, "Past Papers")],
        "2": [file("P.pdf", "troy-hash")],
    }
    secondary = {
        "1016158780": [folder(30, "Mock")],
        "30": [file("M.pdf", "mock-hash")],
    }

    class Resp:
        status_code = 200

        def __init__(self, body):
            self._body = body

        def json(self):
            return self._body

    state = {"mode": "down"}

    def fake_get(url, headers=None, params=None, timeout=None):
        if "panel.example.test" in url:
            if state["mode"] == "down":
                raise drime_service.requests.ConnectionError("panel down")
            return Resp({
                "generated_at": 1,
                "accounts_ok": ["drime"],
                "accounts_failed": ["drime2"],
                "entries": [],
            })
        auth = (headers or {}).get("Authorization", "")
        book = troy if auth == "Bearer key-troy" else secondary
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": book.get(str(params["folderId"]), [])},
        )

    monkeypatch.setattr(drime_service.requests, "get", fake_get)
    try:
        # Phase 1: panel unreachable -> direct walk.
        papers = {i["drime_hash"] for i in drime_service.list_section_files("papers")}
        assert papers == {"troy-hash", "mock-hash"}
        # Phase 2: partial snapshot (one account failed) -> direct walk.
        drime_service.clear_cache()
        state["mode"] = "partial"
        papers = {i["drime_hash"] for i in drime_service.list_section_files("papers")}
        assert papers == {"troy-hash", "mock-hash"}
    finally:
        drime_service.clear_cache()


def _wall_transport(calls: list, total: int = 5000, desc_mode: str = "honored"):
    """Fake Drime reproducing the paging wall verified against the raw
    API: perPage clamped to 100, pages 1-25 distinct, page 26+ repeats
    page 1, last_page fabricates page+1 while the folder exceeds the
    2,500-entry window. desc_mode "honored" serves the other end for
    orderDir=desc, "ignored" serves ascending anyway, "error" answers
    HTTP 422 for descending requests."""

    def entry(i):
        return {"id": str(i), "name": f"f{i}.pdf", "type": "file",
                "hash": f"h{i}", "mime": "application/pdf", "file_size": 1}

    def fake_get(url, headers=None, params=None, timeout=None):
        calls.append(dict(params or {}))
        page = int(params["page"])
        per_page = min(int(params.get("perPage", 100)), 100)
        descending = (params or {}).get("orderDir") == "desc"
        if descending and desc_mode == "error":
            return SimpleNamespace(status_code=422, json=lambda: {})
        window = (
            list(range(max(total - 2500, 0), total))
            if descending and desc_mode == "honored"
            else list(range(min(total, 2500)))
        )
        lo = (page - 1) * per_page
        chunk = window[lo:lo + per_page] or window[:per_page]
        # Honest meta inside the window; fabricated (page + 1) beyond it,
        # exactly as the raw API behaves past the wall.
        last_page = page + 1 if len(window) >= 2500 else -(-len(window) // per_page)
        return SimpleNamespace(
            status_code=200,
            json=lambda: {
                "data": [entry(i) for i in chunk],
                "meta": {"current_page": page, "last_page": last_page},
            },
        )

    return fake_get


def _patch_wall(monkeypatch, calls, total=5000, desc_mode="honored"):
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(drime_service.requests, "get", _wall_transport(calls, total, desc_mode))
    return drime_service


def test_list_children_honest_pagination_small_folder(monkeypatch):
    """A folder inside the wall pages honestly to its short last page:
    every entry exactly once, and no descending pass is needed."""
    calls: list = []
    svc = _patch_wall(monkeypatch, calls, total=250)
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(250)}
    assert len(entries) == 250
    assert not any(c.get("orderDir") == "desc" for c in calls)


def test_list_children_wall_recovers_via_descending_pass(monkeypatch):
    """A 5,000-entry folder: ascending repeats from page 26 with lying
    meta, so the pass must stop on the repeat (not loop, not append
    duplicates) and the descending pass must recover the other end."""
    calls: list = []
    svc = _patch_wall(monkeypatch, calls, total=5000, desc_mode="honored")
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(5000)}
    assert len(entries) == 5000
    assert any(c.get("orderDir") == "desc" for c in calls)


def test_list_children_wall_descending_ignored_terminates(monkeypatch):
    """If Drime ignores orderDir (serves ascending anyway), the union
    is just the ascending window -- truncated, but terminating, with
    no duplicates from the repeated pages."""
    calls: list = []
    svc = _patch_wall(monkeypatch, calls, total=5000, desc_mode="ignored")
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(2500)}
    assert len(entries) == 2500
    assert any(c.get("orderDir") == "desc" for c in calls)


def test_list_children_wall_descending_error_keeps_ascending(monkeypatch):
    """A descending pass that errors (e.g. Drime starts rejecting the
    undocumented parameters) must not lose the ascending result."""
    calls: list = []
    svc = _patch_wall(monkeypatch, calls, total=5000, desc_mode="error")
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(2500)}
    assert len(entries) == 2500


def _ts(seconds: int) -> str:
    from datetime import datetime, timedelta, timezone

    base = datetime(2024, 1, 1, tzinfo=timezone.utc)
    return (base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _vault_entries(total: int, folder_id: str = "42", same_ts_until: int | None = None,
                   foreign: int = 0) -> list[dict]:
    entries = []
    for i in range(total):
        entries.append({
            "id": str(i), "name": f"f{i:05d}.pdf", "type": "file",
            "hash": f"h{i}", "mime": "application/pdf", "file_size": 1,
            "parent_id": int(folder_id) if foreign == 0 or i < total - foreign else 999999,
            "created_at": _ts(0 if same_ts_until is not None and i < same_ts_until else i),
        })
    return entries


def _fake_drime(calls: list, folders: dict, *, honor_filters: bool = True,
                honor_desc: bool = True, count_ok: bool = True,
                count_override: int | None = None):
    """Fake Drime with the wall, ordering, created_at filters and the
    /folders/{id}/count endpoint -- the surface the production
    WhatsApp-bot vault walk uses at ~11k files."""
    import base64
    import json
    import urllib.parse

    def fake_get(url, headers=None, params=None, timeout=None):
        params = params or {}
        calls.append({"url": url, "params": dict(params)})
        if "/folders/" in url and url.rstrip("/").endswith("/count"):
            if not count_ok:
                return SimpleNamespace(status_code=500, json=lambda: {})
            folder_id = url.rstrip("/").split("/")[-2]
            total = count_override if count_override is not None else len(folders[folder_id])
            return SimpleNamespace(status_code=200, json=lambda: {"count": total})
        folder_id = str(params["folderId"])
        lst = list(folders[folder_id])
        order_by = params.get("orderBy")
        if order_by == "created_at":
            lst.sort(key=lambda e: e["created_at"])
        elif order_by == "name" and params.get("orderDir") == "desc" and honor_desc:
            lst.sort(key=lambda e: e["name"], reverse=True)
        if "filters" in params and honor_filters:
            raw = urllib.parse.unquote(params["filters"])
            lower = json.loads(base64.b64decode(raw))[0]["value"]
            lst = [e for e in lst if e["created_at"] >= lower]
        page = int(params["page"])
        per_page = min(int(params.get("perPage", 100)), 100)
        window = lst[:2500]
        lo = (page - 1) * per_page
        chunk = window[lo:lo + per_page] or window[:per_page]
        last_page = page + 1 if len(lst) > 2500 else -(-len(window) // per_page)
        return SimpleNamespace(
            status_code=200,
            json=lambda: {"data": chunk, "meta": {"current_page": page, "last_page": last_page}},
        )

    return fake_get


def _patch_fake_drime(monkeypatch, calls, folders, **kwargs):
    import drime_service
    from config import settings

    monkeypatch.setattr(settings, "drime_api_key", "key-troy")
    monkeypatch.setattr(drime_service.requests, "get", _fake_drime(calls, folders, **kwargs))
    return drime_service


def test_list_children_count_verified_complete_without_recovery(monkeypatch):
    """A folder inside the wall whose count matches the plain walk is
    returned as-is: no windows, no descending pass."""
    calls: list = []
    svc = _patch_fake_drime(monkeypatch, calls, {"42": _vault_entries(250)})
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(250)}
    assert len(entries) == 250
    assert not any("filters" in c["params"] or "orderDir" in c["params"] for c in calls)


def test_list_children_wall_recovers_via_created_at_windows(monkeypatch):
    """A 5,000-entry folder: ascending walls at 2,500, then created_at
    windows (the bot's production technique) recover the rest. The
    descending pass must not be needed."""
    calls: list = []
    svc = _patch_fake_drime(monkeypatch, calls, {"42": _vault_entries(5000)})
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(5000)}
    assert len(entries) == 5000
    assert any("filters" in c["params"] for c in calls)
    assert not any(c["params"].get("orderDir") == "desc" for c in calls)


def test_list_children_filter_ignored_falls_back_to_descending(monkeypatch):
    """If Drime ignores the created_at filter (rows arrive older than
    the bound), windows abandon themselves on the integrity check and
    the descending union still completes the folder."""
    calls: list = []
    svc = _patch_fake_drime(
        monkeypatch, calls, {"42": _vault_entries(5000)}, honor_filters=False
    )
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(5000)}
    assert len(entries) == 5000
    assert any(c["params"].get("orderDir") == "desc" for c in calls)


def test_list_children_stalled_windows_warn_with_exact_counts(monkeypatch, caplog):
    """6,000 entries with 3,000 sharing one timestamp: windows stall
    (no progress possible at that timestamp), descending recovers
    what it can, and the shortfall is reported with exact numbers."""
    calls: list = []
    svc = _patch_fake_drime(
        monkeypatch, calls, {"42": _vault_entries(6000, same_ts_until=3000)}
    )
    entries = svc._list_children("42")
    assert len({e["id"] for e in entries}) == 5000
    assert "5000 of 6000" in caplog.text


def test_list_children_count_down_windows_still_recover(monkeypatch):
    """Count endpoint down (500): the listing proceeds unverified --
    windows still recover the walled folder by draining the filtered
    set, no expected total required."""
    calls: list = []
    svc = _patch_fake_drime(
        monkeypatch, calls, {"42": _vault_entries(5000)}, count_ok=False
    )
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(5000)}
    assert len(entries) == 5000


def test_list_children_skips_foreign_parent_rows(monkeypatch):
    """Rows whose parent_id names another folder are skipped (and
    counted into a warning), never filed under this folder."""
    calls: list = []
    svc = _patch_fake_drime(monkeypatch, calls, {"42": _vault_entries(100, foreign=3)})
    entries = svc._list_children("42")
    assert {e["id"] for e in entries} == {str(i) for i in range(97)}
