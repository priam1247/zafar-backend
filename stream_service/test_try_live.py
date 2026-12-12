"""The try-it tool is how the owner decides whether the panel is trustworthy, so
it must not lie. These cover its parsing, its re-pointing, and its verdicts.
"""
from __future__ import annotations


import pytest

from stream_service import try_live


# --- re-pointing the signed URL ---------------------------------------------


def test_rehost_keeps_path_query_and_signature():
    original = (
        "https://downloads.example.test/dl/google/abc123"
        "?exp=1800000000&sig=SIGNATURE&name=Book.pdf&ticket=tok-7.abc"
    )
    moved = try_live.rehost(original, "https://study.xsystemsdomains.xyz")
    assert moved.startswith("https://study.xsystemsdomains.xyz/dl/google/abc123?")
    # The signature and ticket must survive byte for byte, or the panel 403s.
    for part in ("exp=1800000000", "sig=SIGNATURE", "name=Book.pdf", "ticket=tok-7.abc"):
        assert part in moved


def test_rehost_strips_a_trailing_slash_on_the_panel():
    moved = try_live.rehost("https://w.example/dl/google/a?exp=1&sig=s&ticket=t", "https://p.example/")
    assert moved.startswith("https://p.example/dl/google/a?")


def test_rehost_keeps_the_path_so_the_source_is_preserved():
    """The source (google/drime) is inside the signed message. Rewriting the path
    would change it and invalidate the signature."""
    moved = try_live.rehost("https://w.example/dl/drime/h1?exp=1&sig=s&ticket=t", "https://p.example")
    assert "/dl/drime/h1" in moved


# --- reading the API's replies ----------------------------------------------


def test_detail_extracts_the_api_message():
    body = b'{"detail": "Daily download limit reached"}'
    assert "Daily download limit" in try_live._detail(body, {})


def test_detail_falls_back_to_the_error_code_when_the_body_is_empty():
    text = try_live._detail(b"", {"X-Error-Code": "db_unreachable"})
    assert "db_unreachable" in text


def test_a_non_json_body_is_shown_not_swallowed():
    assert "Bad Gateway" in try_live._detail(b"Bad Gateway", {})


def _args(out, interrupt_after):
    """The argparse namespace cmd_test expects. A plain class body cannot see a
    test's local variables, which is why this is a function."""
    from types import SimpleNamespace

    return SimpleNamespace(
        api="http://api", email="a@b.c", password="p", file_id="x",
        source="google", panel="http://panel", out=str(out),
        interrupt_after=interrupt_after,
    )


# --- the verdict ------------------------------------------------------------
# These pin the three ways a resume can look fine and still be wrong.


def test_a_200_on_resume_is_reported_as_a_problem(tmp_path, monkeypatch, capsys):
    out = tmp_path / "f.pdf"
    out.write_bytes(b"%PDF-1.4" + b"x" * 200_000)

    monkeypatch.setattr(try_live, "login", lambda *a, **k: "t")
    monkeypatch.setattr(try_live, "request_ticket", lambda *a, **k: {"url": "https://w.example/dl/google/x?exp=1&sig=s&ticket=t"})
    monkeypatch.setattr(
        try_live, "stream",
        lambda *a, **k: {"status": 200, "bytes": 100, "seconds": 0.1,
                         "headers": {"Content-Length": "300000", "Accept-Ranges": "bytes",
                                     "Content-Type": "application/pdf"}, "url": "u"},
    )
    monkeypatch.setattr(
        try_live, "resume",
        lambda *a, **k: {"status": 200, "resumed_from": 100, "bytes": 300000,
                         "size": 300100, "content_range": None, "matches_expected": False,
                         "seconds": 0.1},
    )

    args = _args(out, interrupt_after=100)

    assert try_live.cmd_test(args) == 1
    printed = capsys.readouterr().out
    assert "expected 206" in printed
    assert "RESULT: resume is NOT correct" in printed


def test_a_misaligned_content_range_is_reported(tmp_path, monkeypatch, capsys):
    out = tmp_path / "f.pdf"
    out.write_bytes(b"%PDF-1.4" + b"x" * 100)

    monkeypatch.setattr(try_live, "login", lambda *a, **k: "t")
    monkeypatch.setattr(try_live, "request_ticket", lambda *a, **k: {"url": "https://w.example/dl/google/x?exp=1&sig=s&ticket=t"})
    monkeypatch.setattr(
        try_live, "stream",
        lambda *a, **k: {"status": 200, "bytes": 262144, "seconds": 0.1,
                         "headers": {"Content-Length": "2000000"}, "url": "u"},
    )
    monkeypatch.setattr(
        try_live, "resume",
        lambda *a, **k: {"status": 206, "resumed_from": 262144, "bytes": 100,
                         "size": 262244, "content_range": "bytes 0-99/2000000",
                         "matches_expected": False, "seconds": 0.1},
    )

    args = _args(out, interrupt_after=262144)

    assert try_live.cmd_test(args) == 1
    assert "does not start at the byte already held" in capsys.readouterr().out


def test_a_wrong_length_is_reported(tmp_path, monkeypatch, capsys):
    out = tmp_path / "f.pdf"
    out.write_bytes(b"%PDF-1.4")

    monkeypatch.setattr(try_live, "login", lambda *a, **k: "t")
    monkeypatch.setattr(try_live, "request_ticket", lambda *a, **k: {"url": "https://w.example/dl/google/x?exp=1&sig=s&ticket=t"})
    monkeypatch.setattr(
        try_live, "stream",
        lambda *a, **k: {"status": 200, "bytes": 10, "seconds": 0.1,
                         "headers": {"Content-Length": "2000000"}, "url": "u"},
    )
    monkeypatch.setattr(
        try_live, "resume",
        lambda *a, **k: {"status": 206, "resumed_from": 10, "bytes": 10, "size": 20,
                         "content_range": "bytes 10-19/20", "matches_expected": False,
                         "seconds": 0.1},
    )

    args = _args(out, interrupt_after=10)

    assert try_live.cmd_test(args) == 1
    assert "final size 20 != Content-Length 2000000" in capsys.readouterr().out


# --- the token cache --------------------------------------------------------


def test_the_token_file_is_private(monkeypatch, tmp_path):
    """A bearer token in a world-readable file is a credential leak."""
    cache = tmp_path / "token"
    monkeypatch.setattr(try_live, "TOKEN_CACHE", str(cache))
    try_live._store_token("secret-token")
    assert cache.read_text() == "secret-token"
    assert (cache.stat().st_mode & 0o077) == 0, "token file must not be group/world readable"
    assert try_live._cached_token() == "secret-token"


def test_a_missing_cache_is_not_an_error(monkeypatch, tmp_path):
    monkeypatch.setattr(try_live, "TOKEN_CACHE", str(tmp_path / "absent"))
    assert try_live._cached_token() is None


# --- the ticket it is given is a real one -----------------------------------


def test_request_ticket_rejects_a_response_without_a_url(monkeypatch):
    monkeypatch.setattr(try_live, "_request", lambda *a, **k: (200, {}, b'{"download_id": 1}'))
    with pytest.raises(try_live.Failure):
        try_live.request_ticket("http://api", "tok", "f1")


def test_request_ticket_reports_the_api_message_on_failure(monkeypatch):
    monkeypatch.setattr(
        try_live, "_request",
        lambda *a, **k: (429, {"Retry-After": "60"}, b'{"detail": "Daily download limit reached"}'),
    )
    with pytest.raises(try_live.Failure) as caught:
        try_live.request_ticket("http://api", "tok", "f1")
    assert "429" in str(caught.value) and "Daily download limit" in str(caught.value)
