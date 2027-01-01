"""Tests for the panel downloader.

Two things decide whether this is safe to point the website at:

  * an allowance is spent exactly when a transfer starts, and its 429 reaches the
    student with the API's own Retry-After;
  * a resumed transfer appends the right bytes, and an impossible range is
    refused rather than answered with the whole file (which would corrupt it).

Everything else here guards the failures that look like a broken server: a
mangled secret in .env, an HTML error page saved as a PDF, an unexpanded port.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import urllib.error

import pytest

from panel_downloader import run as runner
from panel_downloader.service import (
    Config,
    Upstream,
    check_drime_accounts,
    content_disposition,
    cors_headers,
    expected_signature,
    get_library_snapshot,
    handle_download,
    is_expired,
    library_feed_token,
    load_env_file,
    open_drime,
    parse_range,
    verify_library_token,
    verify_signature,
)

SECRET = "signing-secret"


def config(**overrides) -> Config:
    values = dict(
        secret=SECRET,
        claim_url="https://api.example.test",
        drime_api_key="drime-key",
        drime_api_base="https://app.drime.cloud/api/v1",
        allowed_origins="https://studymw.netlibrary.dpdns.org",
    )
    values.update(overrides)
    return Config(**values)


def query_for(file_id="f1", ticket="tok", expires=None, secret=SECRET):
    expiry = str(expires if expires is not None else int(time.time()) + 600)
    return {
        "exp": [expiry],
        "sig": [expected_signature(secret, file_id, expiry, ticket)],
        "ticket": [ticket],
        "name": ["Book.pdf"],
    }


# --- the signature ----------------------------------------------------------


def test_a_signature_made_with_the_api_secret_verifies():
    sig = expected_signature(SECRET, "f1", "1800000000", "tok")
    assert verify_signature(SECRET, "f1", "1800000000", sig, "tok")


def test_a_different_secret_does_not_verify():
    sig = expected_signature("other-secret", "f1", "1800000000", "tok")
    assert not verify_signature(SECRET, "f1", "1800000000", sig, "tok")


def test_the_ticket_is_inside_the_signature():
    """If it were not, deleting the ticket would skip the allowance entirely."""
    sig = expected_signature(SECRET, "f1", "1800000000", "tok")
    assert not verify_signature(SECRET, "f1", "1800000000", sig, "different-ticket")


def test_the_signature_is_scoped_to_the_drime_message():
    # A signature over any message other than "drime.{id}.{exp}.{ticket}"
    # (e.g. a legacy "google...." one) must not verify.
    legacy = base64.urlsafe_b64encode(
        hmac.new(SECRET.encode(), b"google.f1.1800000000.tok", hashlib.sha256).digest()
    ).decode().rstrip("=")
    assert not verify_signature(SECRET, "f1", "1800000000", legacy, "tok")


def test_an_empty_secret_never_verifies():
    assert not verify_signature("", "f1", "1", "", "tok")


@pytest.mark.parametrize("expiry", ["", "abc", None])
def test_an_unreadable_expiry_counts_as_expired(expiry):
    assert is_expired(expiry)


def test_expiry_is_compared_against_now():
    assert is_expired("100", now=101)
    assert not is_expired("200", now=101)


# --- ranges -----------------------------------------------------------------


def test_whole_file_when_no_range_is_asked():
    assert parse_range(None, 100) == (None, 200)


def test_plain_range_is_inclusive():
    byte_range, status = parse_range("bytes=0-9", 100)
    assert status == 206 and (byte_range.start, byte_range.end) == (0, 9)
    assert byte_range.header(100) == "bytes 0-9/100"


def test_open_ended_range_runs_to_the_end():
    byte_range, status = parse_range("bytes=90-", 100)
    assert status == 206 and (byte_range.start, byte_range.end) == (90, 99)


def test_a_suffix_range_returns_the_tail_not_the_head():
    """bytes=-10 means the LAST 10 bytes. Returning the first 10 makes a
    completeness check compare the wrong data."""
    byte_range, status = parse_range("bytes=-10", 100)
    assert status == 206 and (byte_range.start, byte_range.end) == (90, 99)


def test_a_suffix_longer_than_the_file_returns_everything():
    byte_range, _ = parse_range("bytes=-500", 100)
    assert (byte_range.start, byte_range.end) == (0, 99)


def test_a_range_past_the_end_is_unsatisfiable():
    assert parse_range("bytes=100-", 100) == (None, 416)


@pytest.mark.parametrize("header", ["bytes=-0", "bytes=5-2", "nonsense", "bytes=", "bytes=abc"])
def test_malformed_ranges_are_416_never_a_whole_file(header):
    assert parse_range(header, 100) == (None, 416)


# --- configuration from .env ------------------------------------------------


def test_env_file_is_parsed(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# a comment\n"
        "STREAM_DL_SECRET=abc123\n"
        'CLAIM_URL="https://api.example.test"\n'
        "export DRIME_API_KEY=key-with-$dollar\n"
        "\n"
        "IGNORED_LINE\n"
    )
    values = load_env_file(str(path))
    assert values["STREAM_DL_SECRET"] == "abc123"
    assert values["CLAIM_URL"] == "https://api.example.test"
    # NOT expanded: a secret mangled by shell expansion becomes a silent 403.
    assert values["DRIME_API_KEY"] == "key-with-$dollar"
    assert "IGNORED_LINE" not in values


def test_a_missing_env_file_is_not_an_error(tmp_path):
    assert load_env_file(str(tmp_path / "absent")) == {}


def test_the_process_environment_wins_over_the_file(tmp_path):
    path = tmp_path / ".env"
    path.write_text("STREAM_DL_SECRET=from-file\n")
    from panel_downloader.service import config_from

    cfg = config_from({"STREAM_DL_SECRET": "from-process"}, env_file=str(path))
    assert cfg.secret == "from-process"


def test_ready_is_false_until_all_three_are_present():
    assert config().ready
    assert not config(secret="").ready
    assert not config(claim_url="").ready
    assert not config(drime_api_key="").ready


# --- the route --------------------------------------------------------------


class FakeResponse:
    def __init__(self, body: bytes = b"", status: int = 200, headers=None):
        self._body = body
        self.status = status
        self.headers = headers or {}

    def read(self, size=-1):
        if size is None or size < 0:
            chunk, self._body = self._body, b""
            return chunk
        chunk, self._body = self._body[:size], self._body[size:]
        return chunk

    def close(self):
        pass


def patch_claim(monkeypatch, status_and_retry):
    monkeypatch.setattr("panel_downloader.service.claim", lambda *a, **k: status_and_retry)


def patch_drime(monkeypatch, response):
    monkeypatch.setattr(
        "panel_downloader.service.open_drime",
        lambda *a, **k: Upstream(response, response.status, response.headers),
    )


def body_of(reply) -> bytes:
    return b"".join(reply.payload())


def test_a_valid_link_streams_the_file(monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    patch_drime(monkeypatch, FakeResponse(b"%PDF-1.4 data", 200, {"Content-Length": "13"}))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 200
    assert body_of(reply) == b"%PDF-1.4 data"


def test_the_first_response_advertises_range_support(monkeypatch):
    """Without Accept-Ranges on the 200, some clients restart the file from zero
    instead of resuming after an interruption."""
    patch_claim(monkeypatch, (200, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200, {"Content-Length": "1"}))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.headers["Accept-Ranges"] == "bytes"


def test_a_206_passes_content_range_through(monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    patch_drime(
        monkeypatch,
        FakeResponse(b"partial", 206, {"Content-Range": "bytes 10-16/1000", "Content-Length": "7"}),
    )
    reply = handle_download(query_for(), {}, "bytes=10-16", "f1", config())
    assert reply.status == 206
    assert reply.headers["Content-Range"] == "bytes 10-16/1000"


def test_a_spent_allowance_passes_the_retry_after_through(monkeypatch):
    patch_claim(monkeypatch, (429, "4321"))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 429
    assert reply.headers["Retry-After"] == "4321"
    assert json.loads(reply.body)["detail"] == "Daily download limit reached"


def test_a_rejected_ticket_is_403(monkeypatch):
    patch_claim(monkeypatch, (403, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    assert handle_download(query_for(), {}, None, "f1", config()).status == 403


def test_an_unreachable_api_is_502(monkeypatch):
    patch_claim(monkeypatch, (502, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    assert handle_download(query_for(), {}, None, "f1", config()).status == 502


def test_missing_claim_url_refuses_to_serve_free_bytes(monkeypatch):
    patch_claim(monkeypatch, (503, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    assert handle_download(query_for(), {}, None, "f1", config(claim_url="")).status == 503


def test_a_bad_signature_is_403_and_never_claims(monkeypatch):
    called = []
    monkeypatch.setattr("panel_downloader.service.claim", lambda *a, **k: called.append(a) or (200, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    bad = query_for()
    bad["sig"] = ["AAAA"]
    reply = handle_download(bad, {}, None, "f1", config())
    assert reply.status == 403
    assert called == [], "a bad link must not spend an allowance"


def test_a_stripped_ticket_is_403(monkeypatch):
    q = query_for()
    q["ticket"] = [""]
    assert handle_download(q, {}, None, "f1", config()).status == 403


def test_an_expired_link_is_403(monkeypatch):
    q = query_for(expires=int(time.time()) - 10)
    assert handle_download(q, {}, None, "f1", config()).status == 403


def test_a_drime_outage_is_502_not_an_empty_file(monkeypatch):
    patch_claim(monkeypatch, (200, ""))

    def boom(*a, **k):
        from panel_downloader.service import UpstreamError

        raise UpstreamError("Could not reach Drime", 502)

    monkeypatch.setattr("panel_downloader.service.open_drime", boom)
    assert handle_download(query_for(), {}, None, "f1", config()).status == 502


# --- fetching from Drime ----------------------------------------------------


def test_an_html_body_from_drime_is_refused_not_saved_as_a_pdf(monkeypatch):
    """An error page passed through as application/pdf is how a student ends up
    with a file that will not open."""
    def fake_urlopen(*a, **k):
        return FakeResponse(b"<html>error</html>", 200, {"Content-Type": "text/html"})

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError):
        open_drime(config(), "f1", None)


def test_a_drime_416_stays_416(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 416, "no", {}, None)

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        open_drime(config(), "f1", "bytes=9999-")
    assert caught.value.status == 416


def test_a_rejected_drime_key_is_reported_as_such(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 401, "no", {}, None)

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        open_drime(config(), "f1", None)
    assert "Drime" in str(caught.value)


def test_second_drime_account_key_is_tried_when_first_does_not_hold_the_file(monkeypatch):
    """A signed link carries only the hash; each account answers only for its
    own files, so the panel retries with the second account's key on 404."""
    seen_keys = []

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/pdf"}

        def read(self, *a):
            return b""

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        auth = request.get_header("Authorization")
        seen_keys.append(auth)
        if auth == "Bearer drime-key":
            raise urllib.error.HTTPError(request.full_url, 404, "no", {}, None)
        return FakeResponse()

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    upstream = open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert upstream.status_code == 200
    assert seen_keys == ["Bearer drime-key", "Bearer key-two"]


def test_when_neither_drime_account_holds_the_file_it_is_a_404(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 404, "no", {}, None)

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert caught.value.status == 404


def test_open_drime_logs_which_account_serves_the_file(monkeypatch, caplog):
    """The panel console must show which account served a file, so an
    operator can tell from the log whether both accounts' keys work --
    account 1 (secondary school BOOKS) by panel numbering, account 2
    (troy website)."""
    import logging

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/pdf"}

        def read(self, *a):
            return b""

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        if request.get_header("Authorization") == "Bearer drime-key":
            raise urllib.error.HTTPError(request.full_url, 404, "no", {}, None)
        return FakeResponse()

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    with caplog.at_level(logging.INFO, logger="panel_downloader"):
        upstream = open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert upstream.status_code == 200
    assert "Drime account 1 (secondary school BOOKS) does not hold f1" in caplog.text
    assert "serving f1 via Drime account 2 (troy website)" in caplog.text


def test_account_probes_stay_out_of_the_warning_log(monkeypatch, caplog):
    """A 403 HTML page from the wrong account is expected probing, not a
    failure: no WARNING, no raw markup in the log -- one clean INFO line
    per outcome."""
    import io
    import logging

    html = (b"<!DOCTYPE html>\n<html><head><title>Forbidden</title></head>"
            b"<body><h1>403</h1></body></html>")

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/pdf"}

        def read(self, *a):
            return b""

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        if request.get_header("Authorization") == "Bearer drime-key":
            raise urllib.error.HTTPError(
                request.full_url, 403, "Forbidden", {}, io.BytesIO(html))
        return FakeResponse()

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    with caplog.at_level(logging.DEBUG, logger="panel_downloader"):
        upstream = open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert upstream.status_code == 200
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert "<!DOCTYPE" not in caplog.text and "<html" not in caplog.text
    assert "Drime answered 403 for f1: Forbidden" in caplog.text
    assert "serving f1 via Drime account 2 (troy website)" in caplog.text


def test_final_failure_detail_is_the_error_title_on_one_line(monkeypatch):
    """When every account fails, the surfaced detail is one clean line --
    no markup, no newlines -- so the failure log stays readable."""
    import io

    html = (b"<!DOCTYPE html>\n<html><head><title>Not Found</title></head>"
            b"<body>missing</body></html>")

    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url, 404, "Not Found", {}, io.BytesIO(html))

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert caught.value.status == 404
    assert caught.value.upstream_detail == "Not Found"


def test_non_retryable_answers_still_warn_once_cleanly(monkeypatch, caplog):
    """429 is a real problem, not a probe: it warns -- but on one line,
    with the body collapsed, never as a markup dump."""
    import io
    import logging

    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url, 429, "Too Many Requests", {},
            io.BytesIO(b"slow down\nplease"))

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with caplog.at_level(logging.WARNING, logger="panel_downloader"):
        with pytest.raises(UpstreamError):
            open_drime(config(drime2_api_key="key-two"), "f1", None)
    assert "Drime answered 429 for f1: slow down please" in caplog.text
    assert all("\n" not in r.getMessage() for r in caplog.records)


def test_startup_drime_check_logs_both_accounts_listing(monkeypatch, caplog):
    """At boot the panel reports each account's root listing in its own
    console (some hosts hide the backend's boot log): account number,
    name and folders found -- never an API key."""
    import json
    import logging

    class FakeResponse:
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload):
            self._payload = payload

        def read(self, *a):
            return self._payload

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        auth = request.get_header("Authorization")
        if auth == "Bearer drime-key":
            folders = ["Mock", "MANEB", "Books"]
        else:
            assert auth == "Bearer key-two"
            folders = ["Past Papers", "Books", "Notes"]
        entries = [{"id": str(i), "name": n, "type": "folder"} for i, n in enumerate(folders)]
        return FakeResponse(json.dumps({"data": entries}).encode())

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    with caplog.at_level(logging.INFO, logger="panel_downloader"):
        check_drime_accounts(config(drime2_api_key="key-two"))
    assert "Drime check: account 1 (secondary school BOOKS) OK" in caplog.text
    assert "lists 3 folders: Books, MANEB, Mock" in caplog.text
    assert "Drime check: account 2 (troy website) OK" in caplog.text
    assert "lists 3 folders: Books, Notes, Past Papers" in caplog.text
    assert "key-two" not in caplog.text and "drime-key" not in caplog.text


def test_startup_drime_check_names_missing_key_and_failed_root(monkeypatch, caplog):
    """A slot with no key and a slot whose root refuses both surface as
    single WARNING lines, and the check returns normally either way."""
    import io
    import logging

    html = b"<html><head><title>Forbidden</title></head><body>x</body></html>"

    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url, 403, "Forbidden", {}, io.BytesIO(html))

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    with caplog.at_level(logging.DEBUG, logger="panel_downloader"):
        check_drime_accounts(config())  # no second key in this config
    assert "account 2 (troy website) NOT CONFIGURED" in caplog.text
    assert "account 1 (secondary school BOOKS) FAILED -- HTTP 403 Forbidden" in caplog.text
    assert "<html" not in caplog.text


def test_library_feed_token_derivation_and_verify():
    """The feed token is a deterministic derivation of the signing secret:
    stable for the same secret, different for any other, and verifiable
    in constant time."""
    token = library_feed_token(SECRET)
    assert token == library_feed_token(SECRET)
    assert token != library_feed_token("other-secret")
    assert verify_library_token(SECRET, token)
    assert not verify_library_token(SECRET, "0" * 64)
    assert not verify_library_token("", token)
    assert not verify_library_token(SECRET, "")


def test_library_snapshot_scans_both_accounts_under_backend_ids(tmp_path, monkeypatch):
    """The snapshot walk tags entries with the *backend's* account ids
    (panel slot 1 BOOKS is backend drime2), keeps only the fields the
    backend normaliser needs, and persists to disk for later loads."""
    import json
    import urllib.parse

    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)

    troy = {
        "1476647325": [{"id": "2", "name": "Past Papers", "type": "folder"}],
        "2": [{"id": "21", "name": "MSCE Maneb", "type": "folder"}],
        "21": [{"id": "99", "name": "Paper.pdf", "hash": "h1", "file_size": 10,
                "mime": "application/pdf", "secret_blob": "x"}],
    }
    books = {
        "1016158780": [{"id": "30", "name": "Mock", "type": "folder"}],
        "30": [{"id": "31", "name": "Mock Paper.pdf", "hash": "h2", "file_size": 5}],
    }

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload):
            self._payload = payload

        def read(self, *a):
            return self._payload

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        auth = request.get_header("Authorization")
        tree = books if auth == "Bearer drime-key" else troy
        params = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        assert params["page"] == ["1"]
        return FakeResponse(json.dumps({"data": tree.get(params["folderId"][0], [])}).encode())

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    snapshot = get_library_snapshot(cfg, force=True)

    by_hash = {i["entry"]["hash"]: i for i in snapshot["entries"]}
    assert by_hash["h1"]["account_id"] == "drime"
    assert by_hash["h1"]["path"] == ["Past Papers", "MSCE Maneb"]
    assert by_hash["h2"]["account_id"] == "drime2"
    assert by_hash["h2"]["path"] == ["Mock"]
    assert "secret_blob" not in by_hash["h1"]["entry"]
    assert snapshot["accounts_failed"] == []
    assert set(snapshot["accounts_ok"]) == {"drime", "drime2"}

    # Second load comes from the disk copy: RAM cleared and any further
    # network fetch would explode.
    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)

    def boom(request, timeout=None):
        raise AssertionError("should not fetch")

    monkeypatch.setattr("panel_downloader.service.open_upstream", boom)
    assert get_library_snapshot(cfg)["entries"] == snapshot["entries"]


def test_library_snapshot_records_failed_account_and_keeps_the_other(tmp_path, monkeypatch):
    """One account refusing to list is recorded in accounts_failed while
    the other account still scans -- partial, but labelled."""
    import io

    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, *a):
            return b'{"data": []}'

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        if request.get_header("Authorization") == "Bearer drime-key":
            raise urllib.error.HTTPError(
                request.full_url, 403, "Forbidden", {},
                io.BytesIO(b"<title>Forbidden</title>"))
        return FakeResponse()

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    snapshot = get_library_snapshot(cfg, force=True)
    assert snapshot["accounts_failed"] == ["drime2"]
    assert snapshot["accounts_ok"] == ["drime"]
    assert snapshot["entries"] == []


def test_library_snapshot_paging_wall_recovers_via_descending_pass(tmp_path, monkeypatch):
    """A folder deeper than Drime's 2,500-entry paging wall: ascending
    pages repeat from page 26 while last_page fabricates page+1, so the
    scan must stop on the repeat page (not loop, not trust meta, not
    fail the account) and recover the rest from the descending pass --
    3,000 unique files in the snapshot."""
    import json
    import urllib.parse

    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)

    total = 3000
    seen_desc: list[int] = []

    def entry(i):
        return {"id": str(i), "name": f"f{i}.pdf", "hash": f"h{i}",
                "file_size": 1, "mime": "application/pdf"}

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload):
            self._payload = payload

        def read(self, *a):
            return self._payload

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        params = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        folder = params["folderId"][0]
        page = int(params["page"][0])
        if request.get_header("Authorization") == "Bearer drime-key":
            return FakeResponse(b'{"data": []}')
        if folder == "1476647325":
            payload = {"data": [{"id": "2", "name": "Big", "type": "folder"}]}
            return FakeResponse(json.dumps(payload).encode())
        descending = params.get("orderDir") == ["desc"]
        if descending:
            seen_desc.append(page)
        window = list(range(total - 2500, total)) if descending else list(range(2500))
        lo = (page - 1) * 100
        chunk = window[lo:lo + 100] or window[:100]
        payload = {
            "data": [entry(i) for i in chunk],
            "meta": {"current_page": page, "last_page": page + 1},
        }
        return FakeResponse(json.dumps(payload).encode())

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    snapshot = get_library_snapshot(cfg, force=True)

    hashes = [i["entry"]["hash"] for i in snapshot["entries"]]
    assert snapshot["accounts_failed"] == []
    assert len(hashes) == total
    assert set(hashes) == {f"h{i}" for i in range(total)}
    assert seen_desc  # the descending pass actually ran


def _panel_vault_urlopen(total, *, count_override=None):
    """Fake Drime for panel scans: BOOKS empty; the troy root holds one
    folder (id 2) with `total` entries carrying distinct created_at
    timestamps, behind the paging wall and served with created_at
    filters, name-descending order and the count endpoint -- the
    surface the WhatsApp bot's production vault walk uses."""
    import base64
    import json
    import urllib.parse
    from datetime import datetime, timedelta, timezone

    base = datetime(2024, 1, 1, tzinfo=timezone.utc)
    entries = [{
        "id": str(i), "name": f"f{i:05d}.pdf", "hash": f"h{i}",
        "file_size": 1, "mime": "application/pdf", "parent_id": 2,
        "created_at": (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    } for i in range(total)]
    calls: list[dict] = []

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload):
            self._payload = payload

        def read(self, *a):
            return self._payload

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        parsed = urllib.parse.urlparse(request.full_url)
        params = urllib.parse.parse_qs(parsed.query)
        calls.append(dict(params))
        if parsed.path.endswith("/count"):
            folder = parsed.path.rstrip("/").split("/")[-2]
            counts = {"1476647325": 1, "1016158780": 0, "2": count_override or total}
            return FakeResponse(json.dumps({"count": counts.get(folder, 0)}).encode())
        if request.get_header("Authorization") == "Bearer drime-key":
            return FakeResponse(b'{"data": []}')
        folder = params["folderId"][0]
        if folder == "1476647325":
            payload = {"data": [{"id": "2", "name": "Big", "type": "folder",
                                 "parent_id": 1476647325}]}
            return FakeResponse(json.dumps(payload).encode())
        lst = list(entries)
        order_by = params.get("orderBy", [None])[0]
        if order_by == "created_at":
            lst.sort(key=lambda e: e["created_at"])
        elif order_by == "name" and params.get("orderDir") == ["desc"]:
            lst.sort(key=lambda e: e["name"], reverse=True)
        if "filters" in params:
            raw = urllib.parse.unquote(params["filters"][0])
            lower = json.loads(base64.b64decode(raw))[0]["value"]
            lst = [e for e in lst if e["created_at"] >= lower]
        page = int(params["page"][0])
        window = lst[:2500]
        chunk = window[(page - 1) * 100:page * 100] or window[:100]
        last_page = page + 1 if len(lst) > 2500 else -(-len(window) // 100)
        payload = {"data": chunk, "meta": {"current_page": page, "last_page": last_page}}
        return FakeResponse(json.dumps(payload).encode())

    return fake_urlopen, calls


def test_library_snapshot_recovers_wall_folder_via_windows(tmp_path, monkeypatch):
    """3,000 files in one folder (past Drime's 2,500 paging wall):
    ascending stalls at the wall, created_at windows recover the
    rest -- the technique the WhatsApp bot runs in production --
    and timestamps are kept in the snapshot entries."""
    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)
    fake_urlopen, calls = _panel_vault_urlopen(3000)
    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    snapshot = get_library_snapshot(cfg, force=True)

    hashes = [i["entry"]["hash"] for i in snapshot["entries"]]
    assert snapshot["accounts_failed"] == []
    assert len(hashes) == 3000
    assert set(hashes) == {f"h{i}" for i in range(3000)}
    assert all("created_at" in i["entry"] for i in snapshot["entries"])
    assert any("filters" in c for c in calls)
    assert not any(c.get("orderDir") == ["desc"] for c in calls)


def test_library_snapshot_count_mismatch_warns_with_numbers(tmp_path, monkeypatch, caplog):
    """Count endpoint says 4,500 but listing can only ever produce
    4,000: windows drain, descending adds nothing, and the panel
    console gets the exact shortfall instead of a silent pass."""
    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)
    fake_urlopen, _calls = _panel_vault_urlopen(4000, count_override=4500)
    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    snapshot = get_library_snapshot(cfg, force=True)

    assert len(snapshot["entries"]) == 4000
    assert "4000 of 4500" in caplog.text


def test_library_scan_diagnostics_count_shelf_exclusions(tmp_path, monkeypatch, caplog):
    """The scan log partitions entries the website shelves drop --
    no download hash, no name, root-level (no section), duplicate
    hashes -- so a panel-vs-website count gap is explainable from
    the console in numbers instead of guessed at."""
    import json
    import urllib.parse

    monkeypatch.setattr("panel_downloader.service._snapshot_ram", None)
    monkeypatch.setattr("panel_downloader.service._snapshot_building", False)

    troy = {
        "1476647325": [
            {"id": "9", "name": "Loose Root.pdf", "hash": "root-hash", "file_size": 1},
            {"id": "2", "name": "Past Papers", "type": "folder"},
        ],
        "2": [
            {"id": "20", "name": "Paper.pdf", "hash": "dup-hash", "file_size": 1},
            {"id": "21", "name": "Paper Copy.pdf", "hash": "dup-hash", "file_size": 1},
            {"id": "22", "name": "Hashless.pdf", "mimeType": "image/png", "file_size": 1},
            {"id": "23", "hash": "nameless-hash", "file_size": 1},
            {"id": "24", "name": "Notes.docx", "hash": "docx-hash",
             "mimeType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "file_size": 1},
        ],
    }

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self, payload):
            self._payload = payload

        def read(self, *a):
            return self._payload

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        parsed = urllib.parse.urlparse(request.full_url)
        params = urllib.parse.parse_qs(parsed.query)
        if parsed.path.endswith("/count"):
            folder = parsed.path.rstrip("/").split("/")[-2]
            n = 0 if request.get_header("Authorization") == "Bearer drime-key" else len(troy.get(folder, []))
            return FakeResponse(json.dumps({"count": n}).encode())
        if request.get_header("Authorization") == "Bearer drime-key":
            return FakeResponse(b'{"data": []}')
        folder = params["folderId"][0]
        return FakeResponse(json.dumps({"data": troy.get(folder, [])}).encode())

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    cfg = config(drime2_api_key="key-two", cache_dir=str(tmp_path))
    with caplog.at_level(logging.INFO, logger="panel_downloader"):
        get_library_snapshot(cfg, force=True)

    assert (
        "account drime scan diagnostics: 6 entries "
        "(no-hash=1 no-name=1 root-level=1 duplicate-hash=1 non-document=2)"
    ) in caplog.text
    # Per-top-folder counts partition the rest of the panel-vs-website
    # gap: every non-root entry here sits under Past Papers (the .docx
    # counts as a document alongside the PDFs).
    assert "account drime folder 'Past Papers': 5 entries" in caplog.text
    assert "account drime folder '(root)': 1 entries" in caplog.text


def test_the_request_looks_like_the_one_that_already_works(monkeypatch):
    """The uploader that works against Drime sends a browser User-Agent and a
    workspaceId. Python's default agent is the difference, and this is what
    regressed to make a working account fail."""
    seen = {}

    class FakeResponse:
        status = 200
        headers = {"Content-Type": "application/pdf"}

        def read(self, *a):
            return b""

        def close(self):
            pass

    def fake_urlopen(request, timeout=None):
        seen["headers"] = {k.lower(): v for k, v in request.headers.items()}
        seen["url"] = request.full_url
        return FakeResponse()

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    open_drime(config(), "f1", None)

    agent = seen["headers"].get("user-agent", "")
    assert agent.startswith("Mozilla/5.0"), agent
    assert "python-urllib" not in agent.lower()
    assert "workspaceid=" in seen["url"].lower()
    assert seen["headers"].get("accept-language")


def test_the_api_key_is_never_shown_to_the_person_downloading(monkeypatch):
    import io

    key = "super-secret-key-value"

    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url, 403, "Forbidden",
            {}, io.BytesIO(f'{{"message":"bad key {key}"}}'.encode()),
        )

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import Config

    settings = Config(secret="s", claim_url="", drime_api_key=key,
                      drime_api_base="https://app.drime.cloud/api/v1", allowed_origins="")

    reply = None
    import panel_downloader.service as svc
    original = svc.claim
    svc.claim = lambda url, ticket: (200, None)
    try:
        reply = svc.handle_download(
            {"exp": [str(__import__("time").time() + 600)], "sig": ["x"], "ticket": ["t"]},
            {}, None, "f1", settings,
        )
    finally:
        svc.claim = original
    assert key not in str(reply.body)


def test_the_range_header_is_forwarded_to_drime(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout=None):
        seen["range"] = request.headers.get("Range")
        return FakeResponse(b"x", 206, {"Content-Range": "bytes 5-6/100"})

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    open_drime(config(), "f1", "bytes=5-6")
    assert seen["range"] == "bytes=5-6"


# --- headers ----------------------------------------------------------------


def test_disposition_keeps_the_real_name_and_is_safe():
    header = content_disposition("Past Paper 2023 (Q&A).pdf", "fallback")
    assert header.startswith("attachment;")
    assert "filename*=UTF-8''" in header
    assert "/" not in header and "\n" not in header


def test_cors_echoes_only_an_allowed_origin():
    allowed = "https://studymw.netlibrary.dpdns.org"
    assert cors_headers(allowed, allowed)["Access-Control-Allow-Origin"] == allowed
    assert cors_headers("https://evil.example", allowed) == {}


# --- the launcher -----------------------------------------------------------


def test_the_egg_placeholder_python_becomes_a_real_server():
    argv = runner.build_argv({"SERVER_PORT": "2747", "STARTUP_COMMAND": "python"})
    assert argv[0].endswith("gunicorn")
    assert argv[-1] == "panel_downloader.wsgi:application"


def test_it_binds_every_interface_on_the_panels_port():
    argv = runner.build_argv({"SERVER_PORT": "2747", "STARTUP_COMMAND": "python"})
    assert argv[argv.index("--bind") + 1] == "0.0.0.0:2747"


def test_no_timeout_sets_so_a_long_download_is_not_killed():
    argv = runner.build_argv({"SERVER_PORT": "2747"})
    assert argv[argv.index("--timeout") + 1] == "0"


def test_an_unexpanded_port_is_an_error_not_a_guess():
    with pytest.raises(runner.LaunchError):
        runner.resolve_port({"SERVER_PORT": "$SERVER_PORT"})


def test_a_placeholder_in_the_command_is_filled_in():
    command = "gunicorn --bind 0.0.0.0:$SERVER_PORT panel_downloader.wsgi:application"
    assert runner.substitute_port(command, "0.0.0.0", 2747) == (
        "gunicorn --bind 0.0.0.0:2747 panel_downloader.wsgi:application"
    )


def test_a_command_with_no_bind_gets_one():
    assert runner.substitute_port("gunicorn panel_downloader.wsgi:application", "0.0.0.0", 2747) == (
        "gunicorn --bind 0.0.0.0:2747 panel_downloader.wsgi:application"
    )


# --- a range the upstream did not honour ------------------------------------
# Forwarding Range and trusting the reply is how a resumed download gets
# corrupted. These pin the check that prevents it.


class Ranged:
    def __init__(self, status, headers):
        self.status_code = status
        self.headers = headers

    def close(self):
        pass


def test_a_whole_file_instead_of_a_range_is_rejected():
    """Upstream ignored Range and sent 200 with everything: a client would append
    a complete copy onto its partial download."""
    from panel_downloader.service import verify_upstream_range

    response = Ranged(200, {"Content-Length": "2000000"})
    assert verify_upstream_range("bytes=524288-", response) is False


def test_a_206_starting_at_the_wrong_byte_is_rejected():
    from panel_downloader.service import verify_upstream_range

    response = Ranged(206, {"Content-Range": "bytes 0-99/2000"})
    assert verify_upstream_range("bytes=524288-", response) is False


def test_a_206_with_the_wrong_end_is_rejected():
    from panel_downloader.service import verify_upstream_range

    response = Ranged(206, {"Content-Range": "bytes 10-50/2000"})
    assert verify_upstream_range("bytes=10-99", response) is False


def test_a_correct_206_is_accepted():
    from panel_downloader.service import verify_upstream_range

    assert verify_upstream_range("bytes=10-99", Ranged(206, {"Content-Range": "bytes 10-99/2000"}))
    assert verify_upstream_range("bytes=500-", Ranged(206, {"Content-Range": "bytes 500-1999/2000"}))


def test_a_suffix_range_is_checked_against_the_file_end():
    """bytes=-16 means the LAST 16 bytes. A reply of 0-16 is the wrong window and
    must be refused, not passed to a client as its completeness check."""
    from panel_downloader.service import verify_upstream_range

    wrong = Ranged(206, {"Content-Range": "bytes 0-16/2000"})
    right = Ranged(206, {"Content-Range": "bytes 1984-1999/2000"})
    assert verify_upstream_range("bytes=-16", wrong) is False
    assert verify_upstream_range("bytes=-16", right) is True


def test_no_range_requested_requires_a_200():
    from panel_downloader.service import verify_upstream_range

    assert verify_upstream_range(None, Ranged(200, {}))
    assert verify_upstream_range(None, Ranged(206, {"Content-Range": "bytes 0-9/10"})) is False


def test_an_unparseable_content_range_is_rejected():
    from panel_downloader.service import verify_upstream_range

    assert verify_upstream_range("bytes=0-9", Ranged(206, {"Content-Range": "garbage"})) is False


def test_the_proxy_refuses_when_drime_mishandles_the_range(monkeypatch):
    def fake_urlopen(request, timeout=None):
        # Ignores the Range header entirely and sends the whole file.
        return FakeResponse(b"x" * 100, 200, {"Content-Type": "application/pdf"})

    monkeypatch.setattr("panel_downloader.service.open_upstream", fake_urlopen)
    from panel_downloader.service import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        open_drime(config(), "f1", "bytes=50-")
    assert caught.value.status == 502


# --- both upload layouts ----------------------------------------------------
# The first real deploy failed because the files were uploaded into the server
# root instead of into a panel_downloader/ folder, and the start command pointed
# at a path that did not exist. Neither layout may be required in advance.


def test_layout_in_its_own_folder(tmp_path):
    folder = tmp_path / "panel_downloader"
    folder.mkdir()
    (folder / "wsgi.py").write_text("")
    (folder / "run.py").write_text("")
    import importlib.util
    import shutil

    spec = importlib.util.spec_from_file_location("layout_a", folder / "run.py")
    module = importlib.util.module_from_spec(spec)
    shutil.copy(__file__.replace("test_service.py", "run.py"), folder / "run.py")
    spec = importlib.util.spec_from_file_location("layout_a", folder / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.detect_layout(str(tmp_path)) == ("panel_downloader.wsgi:application", str(tmp_path))


def test_layout_with_files_dropped_into_the_root(tmp_path):
    """What actually happened: run.py and wsgi.py sitting in the server root."""
    import importlib.util
    import shutil

    shutil.copy(__file__.replace("test_service.py", "run.py"), tmp_path / "run.py")
    shutil.copy(__file__.replace("test_service.py", "wsgi.py"), tmp_path / "wsgi.py")
    spec = importlib.util.spec_from_file_location("layout_b", tmp_path / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    target, root = module.detect_layout(str(tmp_path))
    assert target == "wsgi:application"
    assert root == str(tmp_path)


def test_no_wsgi_py_anywhere_says_so_instead_of_starting_nothing(tmp_path):
    import importlib.util
    import shutil

    shutil.copy(__file__.replace("test_service.py", "run.py"), tmp_path / "run.py")
    spec = importlib.util.spec_from_file_location("layout_c", tmp_path / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(module.LaunchError) as caught:
        module.detect_layout(str(tmp_path))
    assert "wsgi.py" in str(caught.value)


# --- the launcher must never run itself -------------------------------------
# A real deploy set STARTUP_COMMAND to `python run.py`, which was taken literally:
# the launcher re-ran itself in a loop, the log filled with "[run] command :
# python run.py", and nothing ever listened on a port. It looked like a dead
# server rather than a wrong command.


@pytest.mark.parametrize(
    "command",
    [
        "python run.py",
        "python3 run.py",
        "python ./run.py",
        "python /home/container/run.py",
        "python  run.py",  # the panel may store extra spacing
    ],
)
def test_every_spelling_of_running_this_script_is_recognised(command):
    assert runner.is_this_launcher(command) is True


@pytest.mark.parametrize(
    "command",
    [
        "python",
        "/usr/local/bin/python",
        "python app.py",
        "gunicorn wsgi:application",
        "node index.js",
        "",
    ],
)
def test_a_real_command_is_not_mistaken_for_the_launcher(command):
    assert runner.is_this_launcher(command) is False


@pytest.mark.parametrize("command", ["python run.py", "python3 ./run.py", "python /home/container/run.py"])
def test_the_launcher_in_the_startup_command_is_replaced_by_a_server(command):
    """The whole bug: this must resolve to gunicorn, never to itself."""
    resolved = runner.resolve_command({"STARTUP_COMMAND": command})
    # The default command is a template: {port} and {target} are filled by
    # build_argv, so check the shape here and the finished command below.
    assert "gunicorn" in resolved
    assert "{target}" in resolved


def test_a_genuinely_different_command_is_still_respected():
    command = "gunicorn --workers 2 --bind 0.0.0.0:9999 wsgi:application"
    assert runner.resolve_command({"STARTUP_COMMAND": command}) == command


def test_the_target_is_filled_in_for_both_layouts():
    argv = runner.build_argv({"SERVER_PORT": "2747", "STARTUP_COMMAND": "python run.py"})
    assert argv[-1].endswith("wsgi:application")
    assert "{target}" not in " ".join(argv)


# --- the redirect to presigned storage --------------------------------------
# Drime answers a download with a 302 to presigned S3. Sending the Bearer header
# along with it makes S3 refuse the request outright:
#   "Only one auth mechanism allowed; only the X-Amz-Algorithm query parameter,
#    Signature query string parameter or the Authorization header should be
#    specified"
# That is a hard failure, not a slow one, and it arrived as a 502 on the site.


def test_the_api_key_is_dropped_when_the_redirect_goes_to_another_host():
    from panel_downloader.service import _DropAuthOnRedirect

    handler = _DropAuthOnRedirect()
    request = urllib.request.Request(
        "https://app.drime.cloud/api/v1/file-entries/download/f1",
        headers={"Authorization": "Bearer secret", "Range": "bytes=10-"},
    )
    following = handler.redirect_request(
        request, None, 302, "Found", {},
        "https://cdn.example/bucket/f.pdf?X-Amz-Signature=abc",
    )
    assert following is not None
    sent = {k.lower(): v for k, v in following.headers.items()} | {
        k.lower(): v for k, v in following.unredirected_hdrs.items()
    }
    assert "authorization" not in sent
    # Range must survive: storage needs it to serve a partial body.
    assert sent.get("range") == "bytes=10-"


def test_a_redirect_chain_is_followed_and_served():
    """End to end through a real local server: 302 to a presigned URL that
    refuses double authentication, exactly as storage does."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    body = b"%PDF-1.4 " + b"x" * 5000

    class Storage(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.headers.get("Authorization"):
                payload = (b"<Error><Code>InvalidArgument</Code><Message>Only one auth "
                           b"mechanism allowed</Message></Error>")
                self.send_response(400)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    storage = HTTPServer(("127.0.0.1", 0), Storage)
    threading.Thread(target=storage.serve_forever, daemon=True).start()
    port = storage.server_address[1]

    class Api(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/bucket/f.pdf?X-Amz-Signature=abc")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    api = HTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    try:
        from panel_downloader.service import Config, open_drime

        settings = Config(
            secret="s", claim_url="", drime_api_key="the-key",
            drime_api_base=f"http://127.0.0.1:{api.server_address[1]}/api/v1",
            allowed_origins="",
        )
        upstream = open_drime(settings, "f1", None)
        try:
            assert upstream.status_code == 200
            assert b"".join(upstream.iter_bytes()) == body
        finally:
            upstream.close()
    finally:
        api.shutdown()
        storage.shutdown()


def test_a_redirect_within_the_same_host_keeps_the_key():
    """An internal redirect is the same realm; only a host change must drop it."""
    from panel_downloader.service import _DropAuthOnRedirect

    request = urllib.request.Request(
        "https://app.drime.cloud/api/v1/file-entries/download/f1",
        headers={"Authorization": "Bearer secret"},
    )
    following = _DropAuthOnRedirect().redirect_request(
        request, None, 307, "Temporary Redirect", {},
        "https://app.drime.cloud/api/v1/other/f1",
    )
    sent = {k.lower(): v for k, v in following.headers.items()} | {
        k.lower(): v for k, v in following.unredirected_hdrs.items()
    }
    assert sent.get("authorization") == "Bearer secret"


# --- the WSGI entrypoint in the flat layout ---------------------------------
# service.py/run.py are unit-tested above, but wsgi.py itself had no test, and
# it crashed exactly where its whole fallback exists for: with the files dropped
# straight into the server root (no panel_downloader package), _cors_for imported
# cors_headers from the package, so every browser preflight died with
# ModuleNotFoundError while /healthz kept answering fine.


def test_flat_layout_wsgi_answers_preflight_and_healthz(tmp_path):
    import shutil
    import subprocess
    import sys

    here = tmp_path
    for name in ("service.py", "wsgi.py"):
        shutil.copy(__file__.replace("test_service.py", name), here / name)

    script = (
        "from werkzeug.test import create_environ\n"
        "import wsgi\n"
        "seen = {}\n"
        "def sr(status, headers, exc_info=None):\n"
        "    seen['status'] = status\n"
        "    seen['headers'] = dict(headers)\n"
        "env = create_environ(path='/dl/drime/f1', method='OPTIONS',\n"
        "                     headers={'Origin': 'https://studymw.netlibrary.dpdns.org'})\n"
        "b''.join(wsgi.application(env, sr))\n"
        "assert seen['status'].startswith('204'), seen\n"
        "assert seen['headers'].get('Access-Control-Allow-Origin') == 'https://studymw.netlibrary.dpdns.org', seen\n"
        "env = create_environ(path='/healthz', method='GET')\n"
        "body = b''.join(wsgi.application(env, sr))\n"
        "assert b'cache_files' in body and b'cache_bytes' in body, body\n"
        "print('ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(here),
        capture_output=True,
        text=True,
        env={
            **__import__("os").environ,
            "STREAM_DL_SECRET": "s",
            "CLAIM_URL": "https://api.example.test",
            "DRIME_API_KEY": "k",
            "ALLOWED_ORIGINS": "https://studymw.netlibrary.dpdns.org",
        },
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout


# --- claim only once Drime can actually serve the file -----------------------
# Regression: the claim used to run before open_drime(), so a Drime outage,
# a rejected key or an HTML error page spent the student's allowance on a
# download that never existed.


def test_a_drime_outage_does_not_spend_the_allowance(monkeypatch):
    claimed = []
    monkeypatch.setattr(
        "panel_downloader.service.claim", lambda *a, **k: claimed.append(a) or (200, "")
    )

    def boom(*a, **k):
        from panel_downloader.service import UpstreamError

        raise UpstreamError("Could not reach Drime", 502)

    monkeypatch.setattr("panel_downloader.service.open_drime", boom)
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 502
    assert claimed == [], "a file Drime never served must not cost an allowance unit"


def test_a_refused_claim_closes_the_upstream_unread(monkeypatch):
    closed = []

    class TrackingResponse(FakeResponse):
        def close(self):
            closed.append(True)

    patch_claim(monkeypatch, (429, "4321"))
    patch_drime(monkeypatch, TrackingResponse(b"secret-bytes", 200))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 429
    # Non-navigable: a blind browser navigation must save, not render a tab.
    assert reply.headers.get("Content-Disposition") == 'attachment; filename="download-error.json"'
    assert closed == [True], "a refused claim must close the upstream, not stream it"
    assert b"secret-bytes" not in reply.body


def test_a_first_body_read_failure_is_502_and_never_claims(monkeypatch):
    """LB07: headers alone must not spend the allowance. If the first body
    read fails, nothing was delivered and the claim must never happen."""
    class BrokenRead(FakeResponse):
        def read(self, size=-1):
            raise ConnectionResetError("reset by peer")

    claimed = []
    monkeypatch.setattr(
        "panel_downloader.service.claim",
        lambda *a, **k: claimed.append(True) or (200, ""),
    )
    patch_drime(monkeypatch, BrokenRead(b"", 200, {}))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 502
    assert claimed == [], "no byte delivered, no allowance spent"


def test_an_empty_body_is_502_and_never_claims(monkeypatch):
    """LB07: a 200 with zero body bytes is a failed download, not a sale."""
    claimed = []
    monkeypatch.setattr(
        "panel_downloader.service.claim",
        lambda *a, **k: claimed.append(True) or (200, ""),
    )
    patch_drime(monkeypatch, FakeResponse(b"", 200, {"Content-Length": "0"}))
    reply = handle_download(query_for(), {}, None, "f1", config())
    assert reply.status == 502
    assert claimed == []


@pytest.mark.parametrize("header", ["bytes=abc", "bytes=5-2", "bytes=-0", "bytes=", "nonsense", "bytes=-"])
def test_a_malformed_range_is_416_and_never_fetches_or_claims(monkeypatch, header):
    called = []
    monkeypatch.setattr(
        "panel_downloader.service.claim", lambda *a, **k: called.append("claim") or (200, "")
    )
    monkeypatch.setattr(
        "panel_downloader.service.open_drime", lambda *a, **k: called.append("fetch")
    )
    reply = handle_download(query_for(), {}, header, "f1", config())
    assert reply.status == 416
    assert called == [], "a malformed Range must be refused before fetching or claiming"


@pytest.mark.parametrize("header", [None, "", "bytes=0-9", "bytes=90-", "bytes=-10", "bytes=0-9,20-29"])
def test_well_formed_ranges_pass_the_syntax_check(header):
    from panel_downloader.service import well_formed_range

    assert well_formed_range(header) is True


# --- disk cache: hot Drime files live on this host -----------------------------

def _counting_drime(monkeypatch, body, calls):
    def fake(*args, **kwargs):
        calls.append(1)
        return Upstream(
            FakeResponse(body, 200, {"Content-Length": str(len(body))}),
            200,
            {"Content-Length": str(len(body))},
        )

    monkeypatch.setattr("panel_downloader.service.open_drime", fake)


def test_full_download_is_cached_and_served_locally_afterwards(tmp_path, monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    calls = []
    _counting_drime(monkeypatch, b"%PDF-CACHED", calls)
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)

    first = handle_download(query_for("f1"), {}, None, "f1", cfg)
    assert first.status == 200
    assert body_of(first) == b"%PDF-CACHED"
    assert calls == [1]
    assert (tmp_path / "f1").read_bytes() == b"%PDF-CACHED"

    def forbidden(*args, **kwargs):
        raise AssertionError("upstream must not be called for a cached file")

    monkeypatch.setattr("panel_downloader.service.open_drime", forbidden)
    second = handle_download(query_for("f1", ticket="tok-2"), {}, None, "f1", cfg)
    assert second.status == 200
    assert body_of(second) == b"%PDF-CACHED"


def test_cached_download_honours_range_without_touching_upstream(tmp_path, monkeypatch):
    (tmp_path / "f1").write_bytes(b"0123456789")
    patch_claim(monkeypatch, (200, ""))
    monkeypatch.setattr(
        "panel_downloader.service.open_drime",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no upstream on a cache hit")),
    )
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)
    reply = handle_download(query_for("f1"), {}, "bytes=2-5", "f1", cfg)
    assert reply.status == 206
    assert reply.headers["Content-Range"] == "bytes 2-5/10"
    assert body_of(reply) == b"2345"


def test_cached_download_still_claims_before_serving(tmp_path, monkeypatch):
    """A cache hit must not become a free download: the allowance still gates it."""
    (tmp_path / "f1").write_bytes(b"data")
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)

    patch_claim(monkeypatch, (403, ""))
    refused = handle_download(query_for("f1"), {}, None, "f1", cfg)
    assert refused.status == 403

    patch_claim(monkeypatch, (429, "60"))
    limited = handle_download(query_for("f1"), {}, None, "f1", cfg)
    assert limited.status == 429
    assert limited.headers["Retry-After"] == "60"


def test_aborted_stream_is_not_cached(tmp_path, monkeypatch):
    patch_claim(monkeypatch, (200, ""))

    class FlakyResponse(FakeResponse):
        def __init__(self):
            super().__init__(b"0123456789" * 4, 200, {"Content-Length": "40"})
            self.reads = 0

        def read(self, size=-1):
            self.reads += 1
            if self.reads > 1:
                raise ConnectionResetError("client went away")
            return super().read(4)

    monkeypatch.setattr(
        "panel_downloader.service.open_drime",
        lambda *a, **k: Upstream(FlakyResponse(), 200, {"Content-Length": "40"}),
    )
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)
    reply = handle_download(query_for("f1"), {}, None, "f1", cfg)
    assert reply.status == 200
    with pytest.raises(ConnectionResetError):
        body_of(reply)
    assert list(tmp_path.iterdir()) == []


def test_truncated_stream_is_not_cached_as_complete(tmp_path, monkeypatch):
    """W-1: a clean EOF short of the declared size is still a truncated file.

    The upstream promises 40 bytes (Content-Length) but closes cleanly
    after 10. `iter_bytes` ending is indistinguishable from a real EOF at
    this layer, so promotion to the cache must compare bytes written
    against the declared size — otherwise the stub is stored under the real
    file id and served, complete-looking, to every later student.
    """
    patch_claim(monkeypatch, (200, ""))
    patch_drime(
        monkeypatch,
        FakeResponse(b"0123456789", 200, {"Content-Length": "40"}),
    )
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)
    reply = handle_download(query_for("f1"), {}, None, "f1", cfg)
    assert reply.status == 200
    # The bytes that did arrive are still streamed to this student...
    assert body_of(reply) == b"0123456789"
    # ...but nothing is promoted to the cache.
    assert list(tmp_path.iterdir()) == []


def test_range_response_is_not_cached(tmp_path, monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    patch_drime(
        monkeypatch,
        FakeResponse(b"partial", 206, {"Content-Range": "bytes 2-8/20", "Content-Length": "7"}),
    )
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10_000)
    reply = handle_download(query_for("f1"), {}, "bytes=2-8", "f1", cfg)
    assert reply.status == 206
    assert body_of(reply) == b"partial"
    assert list(tmp_path.iterdir()) == []


def test_cache_evicts_oldest_files_over_the_limit(tmp_path, monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    bodies = {"fa": b"AAAAAA", "fb": b"BBBBBB"}

    def fake(_config, file_id, range_header=None):
        body = bodies[file_id]
        return Upstream(
            FakeResponse(body, 200, {"Content-Length": str(len(body))}),
            200,
            {"Content-Length": str(len(body))},
        )

    monkeypatch.setattr("panel_downloader.service.open_drime", fake)
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=10)

    assert body_of(handle_download(query_for("fa"), {}, None, "fa", cfg)) == b"AAAAAA"
    os.utime(tmp_path / "fa", (1_000_000, 1_000_000))  # make fa unambiguously oldest
    assert body_of(handle_download(query_for("fb"), {}, None, "fb", cfg)) == b"BBBBBB"

    assert not (tmp_path / "fa").exists()
    assert (tmp_path / "fb").read_bytes() == b"BBBBBB"


def test_cache_disabled_when_max_bytes_is_zero(tmp_path, monkeypatch):
    patch_claim(monkeypatch, (200, ""))
    calls = []
    _counting_drime(monkeypatch, b"DATA", calls)
    cfg = config(cache_dir=str(tmp_path), cache_max_bytes=0)
    assert body_of(handle_download(query_for("f1"), {}, None, "f1", cfg)) == b"DATA"
    assert calls == [1]
    assert list(tmp_path.iterdir()) == []


# --- claim retries: a sleeping backend must not fail the download -----------


class _ClaimReply:
    """urlopen context-manager stand-in for the claim call."""

    def __init__(self, status=200, retry_after=""):
        self.status = status
        self.headers = {"Retry-After": retry_after} if retry_after else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _stub_claim_urlopen(monkeypatch, outcomes, delays=(0.0, 0.0)):
    """Route service.claim's urlopen through `outcomes`; return the call log.

    Outcomes are consumed in order: an exception instance is raised, anything
    else is returned as the response. Delays default to zero so retries do
    not slow the suite; pass more delays to assert the attempt count.
    """
    import panel_downloader.service as svc

    monkeypatch.setattr(svc, "CLAIM_RETRY_DELAYS", delays)
    remaining = list(outcomes)
    calls = []

    def fake_urlopen(request, timeout=None):
        calls.append(request)
        outcome = remaining.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return svc, calls


def _http_error(status):
    return urllib.error.HTTPError(
        "https://api.example.test/drive/claim/ticket-1", status, "err", {}, None
    )


def test_claim_retries_after_a_network_error_then_succeeds(monkeypatch):
    svc, calls = _stub_claim_urlopen(
        monkeypatch, [urllib.error.URLError("connection refused"), _ClaimReply(200)]
    )
    assert svc.claim("https://api.example.test", "ticket-1") == (200, "")
    assert len(calls) == 2


def test_claim_retries_after_a_backend_503_then_succeeds(monkeypatch):
    svc, calls = _stub_claim_urlopen(monkeypatch, [_http_error(503), _ClaimReply(200)])
    assert svc.claim("https://api.example.test", "ticket-1") == (200, "")
    assert len(calls) == 2


def test_claim_retries_after_a_504_response_then_succeeds(monkeypatch):
    svc, calls = _stub_claim_urlopen(monkeypatch, [_ClaimReply(504), _ClaimReply(200)])
    assert svc.claim("https://api.example.test", "ticket-1") == (200, "")
    assert len(calls) == 2


def test_claim_never_retries_a_definitive_403(monkeypatch):
    svc, calls = _stub_claim_urlopen(monkeypatch, [_http_error(403)])
    assert svc.claim("https://api.example.test", "ticket-1") == (403, "")
    assert len(calls) == 1


def test_claim_passes_a_429_and_its_retry_after_through_without_retrying(monkeypatch):
    svc, calls = _stub_claim_urlopen(monkeypatch, [_ClaimReply(429, "7200")])
    assert svc.claim("https://api.example.test", "ticket-1") == (429, "7200")
    assert len(calls) == 1


def test_claim_gives_up_after_the_configured_attempts(monkeypatch):
    svc, calls = _stub_claim_urlopen(
        monkeypatch,
        [urllib.error.URLError("down"), urllib.error.URLError("down"),
         urllib.error.URLError("down")],
    )
    assert svc.claim("https://api.example.test", "ticket-1") == (502, "")
    assert len(calls) == 3  # first attempt + the two patched-in retries


# --- activity logs -----------------------------------------------------------
# Successful serves used to be silent in the panel console (only errors logged),
# which made "is the panel actually serving?" unanswerable from the server log.


def test_serving_from_drime_logs_an_activity_line(monkeypatch, caplog):
    patch_claim(monkeypatch, (200, ""))
    patch_drime(monkeypatch, FakeResponse(b"%PDF-1.4 data", 200, {"Content-Length": "13"}))
    with caplog.at_level(logging.INFO, logger="panel_downloader"):
        reply = handle_download(
            query_for(file_id="logtest1"), {}, None, "logtest1", config()
        )
    assert reply.status == 200
    assert "served Book.pdf from Drime status=200 bytes=13" in caplog.text


def test_an_invalid_signature_logs_a_warning(monkeypatch, caplog):
    patch_claim(monkeypatch, (200, ""))
    patch_drime(monkeypatch, FakeResponse(b"x", 200))
    bad = query_for()
    bad["sig"] = ["AAAA"]
    with caplog.at_level(logging.WARNING, logger="panel_downloader"):
        reply = handle_download(bad, {}, None, "f1", config())
    assert reply.status == 403
    assert "invalid signature for f1" in caplog.text
