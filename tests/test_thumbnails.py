"""
Tests for the /drive/thumbnail route (the landing's featured-card preview).

The renderer is exercised end-to-end with real bytes — a small PDF is built
in-process with PyMuPDF, so nothing is mocked about the thing that matters:
that the real PDF renders to a bounded JPEG. The network and the shelf walk
are mocked (fake_drive_tree) exactly as the rest of the suite does.
"""
import fitz
import pytest

import models
import thumbnails
from conftest import auth_headers


def _real_pdf_bytes(page_width=595, page_height=842, n_pages=2):
    """A real, tiny PDF, built in-process."""
    doc = fitz.open()
    for i in range(n_pages):
        page = doc.new_page(width=page_width, height=page_height)
        page.insert_text((50, 100), f"Page {i + 1} — Study Malawi Library", fontsize=18)
    data = doc.tobytes()
    doc.close()
    return data


@pytest.fixture(autouse=True)
def clear_thumbnail_cache():
    thumbnails._cache.clear()
    yield
    thumbnails._cache.clear()


@pytest.fixture()
def real_pdf():
    return _real_pdf_bytes()


def _fake_token(client, email="student@gmail.com"):
    """Register a verified student and return a bearer token."""
    client.post("/auth/register", json={"name": "Thumb Student", "email": email, "password": "hunter22"})
    from conftest import delivered_code

    code = delivered_code(email)
    client.post("/auth/verify", json={"email": email, "code": code})
    return client.post("/auth/login", data={"email": email, "password": "hunter22"}).json()["access_token"]


def _stub_drime_fetch(monkeypatch, real_pdf):
    monkeypatch.setattr(thumbnails, "_fetch_drime", lambda meta: real_pdf)


def test_thumbnail_returns_an_image_jpeg_with_caching_headers(client, db_session, fake_drive_tree, monkeypatch, real_pdf):
    """Happy path: real bytes in, bounded JPEG out, private cache headers."""
    _stub_drime_fetch(monkeypatch, real_pdf)
    token = _fake_token(client)

    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 200, res.text
    assert res.headers["content-type"] == "image/jpeg"
    assert res.headers["cache-control"] == "private, max-age=3600"
    assert res.headers["etag"].startswith('"') and res.headers["etag"].endswith('"')
    assert res.content[:2] == b"\xff\xd8"  # JPEG magic

    # The route must never spend quota or issue a download ticket.
    with db_session() as session:
        assert session.query(models.DownloadLog).count() == 0


def test_thumbnail_etag_304_and_in_process_cache_hit(client, fake_drive_tree, monkeypatch, real_pdf):
    """Second fetch is served from cache; a matching ETag yields 304."""
    calls = {"count": 0}

    def counting_fetch(meta):
        calls["count"] += 1
        return real_pdf

    monkeypatch.setattr(thumbnails, "_fetch_drime", counting_fetch)
    token = _fake_token(client)

    first = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    second = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.headers["etag"] == second.headers["etag"]
    assert calls["count"] == 1  # served from the in-process cache on the second request

    etag = first.headers["etag"]
    revalidated = client.get(
        "/drive/thumbnail/file-1",
        headers=auth_headers(token) | {"If-None-Match": etag},
    )
    assert revalidated.status_code == 304
    assert revalidated.headers["etag"] == etag


def test_thumbnail_unknown_file_id_returns_404(client, fake_drive_tree):
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/no-such-file", headers=auth_headers(token))
    assert res.status_code == 404
    assert res.headers["x-error-code"] == "file_missing"


def test_thumbnail_unknown_section_returns_400(client):
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1?section=no-such-section", headers=auth_headers(token))
    assert res.status_code == 400
    assert res.headers["x-error-code"] == "section_unknown"


def test_thumbnail_specific_section_scope_resolves_existing_file(client, fake_drive_tree, monkeypatch, real_pdf):
    _stub_drime_fetch(monkeypatch, real_pdf)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1?section=papers", headers=auth_headers(token))
    assert res.status_code == 200, res.text
    assert res.headers["content-type"] == "image/jpeg"


def test_thumbnail_specific_section_unavailable_returns_502(client, monkeypatch):
    """A named section whose source is down is a 502, not a misleading 404."""
    from errors import APIError

    def always_fail(section, force_refresh=False):
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")

    monkeypatch.setattr("routers.drive._list_section_files", always_fail)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1?section=papers", headers=auth_headers(token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "library_unreachable"


def test_thumbnail_all_sections_unreachable_returns_502(client, monkeypatch):
    from errors import APIError

    def always_fail(section, force_refresh=False):
        raise APIError(status_code=502, detail="The library could not be reached.", code="library_unreachable")

    monkeypatch.setattr("routers.drive._list_section_files", always_fail)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 502


def test_thumbnail_non_pdf_file_returns_422(client, monkeypatch, real_pdf):
    monkeypatch.setattr(
        "routers.drive._list_section_files",
        lambda section, force_refresh=False: [{
            "id": "img-1", "name": "Receipt.pdf", "mimeType": "image/png",
            "size": "100", "category": None,
        }],
    )
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/img-1", headers=auth_headers(token))
    assert res.status_code == 422
    assert res.headers["x-error-code"] == "not_a_pdf"


def test_thumbnail_fetch_failure_returns_502(client, db_session, fake_drive_tree, monkeypatch):
    def boom(meta):
        raise RuntimeError("drime throttle")

    monkeypatch.setattr(thumbnails, "_fetch_drime", boom)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "upstream_error"


def test_thumbnail_unexpected_non_pdf_body_returns_502(client, fake_drive_tree, monkeypatch):
    """A source that returns HTML instead of a PDF is an upstream failure."""
    monkeypatch.setattr(thumbnails, "_fetch_drime", lambda meta: b"<html>not pdf</html>")
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "upstream_error"


def test_thumbnail_render_failure_returns_502(client, fake_drive_tree, monkeypatch, real_pdf):
    _stub_drime_fetch(monkeypatch, real_pdf)

    def boom(pdf_bytes, max_dimension=512, quality=82, max_bytes=1_000_000):
        raise thumbnails.ThumbnailRenderError("boom")

    monkeypatch.setattr(thumbnails, "render_thumbnail", boom)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "thumbnail_generation_failed"


def test_thumbnail_over_input_cap_returns_502(client, fake_drive_tree, monkeypatch, real_pdf):
    _stub_drime_fetch(monkeypatch, real_pdf)
    monkeypatch.setattr(thumbnails, "MAX_INPUT_BYTES", 10)
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/file-1", headers=auth_headers(token))
    assert res.status_code == 502
    assert res.headers["x-error-code"] == "file_too_large"


def test_drime_thumbnail_uses_hash_and_bearer_header(client, monkeypatch, real_pdf):
    """Drime files resolve via their drime_hash and the Bearer API key."""
    class FakeResponse:
        def __init__(self, status_code, content):
            self.status_code = status_code
            self.content = content

    seen = {}

    def fake_get(url, headers=None, timeout=None):
        seen["url"] = url
        seen["authorization"] = headers.get("Authorization")
        return FakeResponse(200, real_pdf)

    monkeypatch.setattr(thumbnails.requests, "get", fake_get)
    monkeypatch.setattr(
        "routers.drive._list_section_files",
        lambda section, force_refresh=False: [{
            "id": "drime~abcdef1234", "drime_hash": "abcdef1234", "source": "drime",
            "name": "Book.pdf", "mimeType": "application/pdf",
            "size": "1000", "category": None,
        }],
    )
    token = _fake_token(client)
    res = client.get("/drive/thumbnail/drime~abcdef1234", headers=auth_headers(token))
    assert res.status_code == 200, res.text
    assert res.headers["content-type"] == "image/jpeg"
    assert "/file-entries/download/abcdef1234" in seen["url"]
    assert seen["authorization"].startswith("Bearer ")

    # A missing drime hash must fail cleanly, never crash.
    monkeypatch.setattr(
        "routers.drive._list_section_files",
        lambda section, force_refresh=False: [{
            "id": "drime~", "source": "drime", "name": "Broken.pdf",
            "mimeType": "application/pdf", "size": "1", "category": None,
        }],
    )
    res2 = client.get("/drive/thumbnail/drime~", headers=auth_headers(token))
    assert res2.status_code == 502
    assert res2.headers["x-error-code"] == "upstream_error"


# --- the renderer's resource bounds, at the unit level ---

def test_render_page_1_respects_the_dimension_cap():
    pdf = _real_pdf_bytes(page_width=3000, page_height=4000)
    pix = thumbnails.render_page_1(pdf, max_dimension=512)
    assert pix.width <= 512 and pix.height <= 512
    assert pix.width > 0 and pix.height > 0

    pix = thumbnails.render_page_1(pdf, max_dimension=50)
    assert pix.width <= 50 and pix.height <= 50


def test_render_thumbnail_refuses_output_over_cap():
    pdf = _real_pdf_bytes()
    with pytest.raises(thumbnails.ThumbnailRenderError):
        thumbnails.render_thumbnail(pdf, max_bytes=1)


def test_render_thumbnail_on_garbage_raises():
    with pytest.raises(thumbnails.ThumbnailRenderError):
        thumbnails.render_thumbnail(b"definitely not a pdf")


def _stub_two_account_keys(monkeypatch):
    monkeypatch.setattr(thumbnails.settings, "drime_api_key", "key-one")
    monkeypatch.setattr(thumbnails.settings, "drime2_api_key", "key-two")


def test_fetch_drime_prefers_the_owning_accounts_key(monkeypatch, real_pdf):
    """A file tagged drime2 is fetched with the second account's key first."""
    _stub_two_account_keys(monkeypatch)

    class FakeResponse:
        def __init__(self, status_code, content=b""):
            self.status_code = status_code
            self.content = content

    seen = []

    def fake_get(url, headers=None, timeout=None):
        seen.append(headers.get("Authorization"))
        if headers.get("Authorization") == "Bearer key-two":
            return FakeResponse(200, real_pdf)
        return FakeResponse(404)

    monkeypatch.setattr(thumbnails.requests, "get", fake_get)
    meta = {"id": "drime~h1", "drime_hash": "h1", "drime_account": "drime2"}
    assert thumbnails._fetch_drime(meta) == real_pdf
    assert seen == ["Bearer key-two"]


def test_fetch_drime_falls_back_to_the_other_account(monkeypatch, real_pdf):
    """Wrong/absent account tag: the other account's key is still tried."""
    _stub_two_account_keys(monkeypatch)

    class FakeResponse:
        def __init__(self, status_code, content=b""):
            self.status_code = status_code
            self.content = content

    seen = []

    def fake_get(url, headers=None, timeout=None):
        seen.append(headers.get("Authorization"))
        if headers.get("Authorization") == "Bearer key-one":
            return FakeResponse(200, real_pdf)
        return FakeResponse(404)

    monkeypatch.setattr(thumbnails.requests, "get", fake_get)
    meta = {"id": "drime~h1", "drime_hash": "h1", "drime_account": "drime2"}
    assert thumbnails._fetch_drime(meta) == real_pdf
    assert seen == ["Bearer key-two", "Bearer key-one"]
