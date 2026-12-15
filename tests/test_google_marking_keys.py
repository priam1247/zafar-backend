"""Marking Keys as Google Drive actually stores them.

Drive holds schemes two ways, and both are real:

    troy website / Marking Keys / Biology 2023.pdf
    troy website / Past Papers / MANEB / Biology 2023 / ... Marking Scheme.pdf

Reading only the first place reported an empty section while the papers beside
those schemes listed normally. Drime already searched both, so the two sources
disagreed about the same library.
"""


import pytest


@pytest.fixture
def drive(monkeypatch):
    import routers.drive as drive_module
    from config import settings

    monkeypatch.setattr(settings, "drive_root_folder_id", "root")
    monkeypatch.setattr(settings, "drime_api_key", "test-key")
    monkeypatch.setattr(settings, "drive_cache_ttl_seconds", 60)
    drive_module._section_id_cache.clear()
    return drive_module


def _wire(monkeypatch, drive, tree):
    """tree: {folder path name -> (id)} resolved by find_child_folder."""

    def fake_find_child_folder(parent_id, name):
        return tree["folders"].get(name.strip().lower())

    def fake_list_files_recursive(folder_id, force_refresh=False):
        return [dict(item) for item in tree["files"].get(folder_id, [])]

    monkeypatch.setattr(drive, "find_child_folder", fake_find_child_folder)
    monkeypatch.setattr(drive, "list_files_recursive", fake_list_files_recursive)


def test_a_scheme_inside_a_papers_subfolder_is_listed(drive, monkeypatch):
    """The case that made the section look empty."""
    tree = {
        "folders": {"marking keys": None, "past papers": "papers"},
        "files": {
            "papers": [
                {"id": "f1", "name": "Biology 2023 Paper.pdf", "category": "Biology 2023"},
                {"id": "f2", "name": "Biology 2023 Marking Scheme.pdf",
                 "category": "Biology 2023"},
                {"id": "f3", "name": "Chemistry 2022 Scheme.pdf", "category": "Chemistry 2022"},
            ]
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("marking-keys", force_refresh=False)
    names = {item["name"] for item in found}
    assert names == {"Biology 2023 Marking Scheme.pdf"}


def test_schemes_in_their_own_folder_are_still_listed(drive, monkeypatch):
    """The layout that already worked must not regress."""
    tree = {
        "folders": {"marking keys": "mk", "past papers": "papers"},
        "files": {
            "mk": [{"id": "m1", "name": "Agriculture 2021.pdf", "category": "Marking Keys"}],
            "papers": [{"id": "p1", "name": "Agriculture 2021 Paper.pdf", "category": "MANEB"}],
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("marking-keys", force_refresh=False)
    assert {item["name"] for item in found} == {"Agriculture 2021.pdf"}


def test_both_layouts_together_are_merged_without_duplicates(drive, monkeypatch):
    tree = {
        "folders": {"marking keys": "mk", "past papers": "papers"},
        "files": {
            "mk": [{"id": "same", "name": "Scheme.pdf", "category": "Marking Keys"}],
            "papers": [
                {"id": "same", "name": "Scheme.pdf", "category": "Marking Keys"},
                {"id": "other", "name": "Mark Scheme 2020.pdf", "category": "MANEB 2020"},
            ],
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("marking-keys", force_refresh=False)
    ids = [item["id"] for item in found]
    assert ids.count("same") == 1
    assert "other" in ids


def test_a_paper_is_not_pulled_into_marking_keys(drive, monkeypatch):
    """Only marking-key folders match; ordinary papers stay out."""
    tree = {
        "folders": {"marking keys": None, "past papers": "papers"},
        "files": {
            "papers": [
                {"id": "p1", "name": "History 2019 Paper.pdf", "category": "History 2019"},
                {"id": "p2", "name": "History 2019 Marking Keys.pdf", "category": "History 2019"},
            ]
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("marking-keys", force_refresh=False)
    assert {item["id"] for item in found} == {"p2"}


def test_other_sections_are_untouched(drive, monkeypatch):
    """Papers must still list every paper, including ones named like schemes."""
    tree = {
        "folders": {"past papers": "papers"},
        "files": {
            "papers": [
                {"id": "p1", "name": "Biology 2023 Paper.pdf", "category": "Biology 2023"},
                {"id": "p2", "name": "Biology 2023 Marking Scheme.pdf", "category": "Biology 2023"},
            ]
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("papers", force_refresh=False)
    assert {item["id"] for item in found} == {"p1", "p2"}


def test_no_google_folder_at_all_and_drime_present_returns_empty(drive, monkeypatch):
    """A Drime-only library must not raise for a section Google does not have."""
    tree = {"folders": {}, "files": {}}
    _wire(monkeypatch, drive, tree)
    assert drive._list_google_section_files("marking-keys", force_refresh=False) == []


def test_missing_marking_keys_folder_with_no_papers_matches_raises(drive, monkeypatch):
    """A missing own folder with nothing in Past Papers must fail loudly.

    Resolution of "Marking Keys" is the contract behind the live shelf: if it
    does not resolve, the real subfolders (MK MSCE Mock, MK JCE, ...) never
    reach the Past Papers scan, which only matches files explicitly named like
    schemes. Returning [] here reports a misconfigured section as an empty one.
    """
    import routers.drive as drive_module

    tree = {
        "folders": {"marking keys": None, "past papers": "papers"},
        "files": {
            "papers": [
                {"id": "p1", "name": "Biology 2023 Paper.pdf", "category": "MSCE Mock"},
                {"id": "p2", "name": "Mathematics 2023 Paper.pdf", "category": "JCE Mock"},
            ]
        },
    }
    _wire(monkeypatch, drive, tree)
    with pytest.raises(drive_module.APIError) as excinfo:
        drive._list_google_section_files("marking-keys", force_refresh=False)
    assert excinfo.value.code == "section_unknown"


def test_missing_own_folder_degrades_to_papers_scan_matches(drive, monkeypatch):
    """A missing own folder with schemes found in Past Papers is a degraded,
    useful answer -- not an error."""
    tree = {
        "folders": {"marking keys": None, "past papers": "papers"},
        "files": {
            "papers": [
                {"id": "p1", "name": "Biology 2023 Paper.pdf", "category": "MSCE Mock"},
                {"id": "p2", "name": "Biology 2023 Marking Scheme.pdf", "category": "MSCE Maneb"},
            ]
        },
    }
    _wire(monkeypatch, drive, tree)
    found = drive._list_google_section_files("marking-keys", force_refresh=False)
    assert {item["id"] for item in found} == {"p2"}


def test_own_folder_empty_is_a_legitimate_empty_section(drive, monkeypatch):
    """Own folder resolves but holds no PDFs: that is a real empty library, not
    a misconfiguration."""
    tree = {
        "folders": {"marking keys": "mk", "past papers": "papers"},
        "files": {
            "mk": [],
            "papers": [{"id": "p1", "name": "Biology 2023 Paper.pdf", "category": "MSCE Mock"}],
        },
    }
    _wire(monkeypatch, drive, tree)
    assert drive._list_google_section_files("marking-keys", force_refresh=False) == []
