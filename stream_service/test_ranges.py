"""Range handling, proved against the failure it prevents.

A download that is interrupted resumes only if the client is told, on the very
first response, that ranges are supported, and only if the bytes it asks for are
the bytes it gets. These tests pin both, for both entrypoints.
"""
import pytest

from stream_service.policy import parse_range

DATA = bytes(range(256)) * 2  # 512 distinct-ish bytes


def test_whole_file_when_no_range_asked():
    byte_range, status = parse_range(None, len(DATA))
    assert (byte_range, status) == (None, 200)


def test_plain_range_is_inclusive_of_its_last_byte():
    byte_range, status = parse_range("bytes=0-99", len(DATA))
    assert status == 206
    assert byte_range.header(len(DATA)) == "bytes 0-99/512"
    assert len(byte_range.slice_of(DATA)) == 100


def test_open_ended_range_runs_to_the_end():
    byte_range, status = parse_range("bytes=500-", len(DATA))
    assert status == 206
    # 512-byte file: start 500 is inside it, so this is the final 12 bytes.
    assert byte_range.slice_of(DATA) == DATA[500:]


def test_suffix_range_returns_the_tail_not_the_head():
    """bytes=-50 means the LAST 50 bytes. Returning the first 50 silently
    corrupts every resumed file that ends with a completeness probe."""
    byte_range, status = parse_range("bytes=-50", len(DATA))
    assert status == 206
    assert byte_range.slice_of(DATA) == DATA[-50:]


def test_suffix_longer_than_file_returns_everything():
    byte_range, status = parse_range("bytes=-9999", len(DATA))
    assert status == 206
    assert byte_range.slice_of(DATA) == DATA


def test_start_past_the_end_is_not_satisfiable():
    byte_range, status = parse_range("bytes=512-", len(DATA))
    assert (byte_range, status) == (None, 416)


@pytest.mark.parametrize("header", ["bytes=-0", "bytes=5-2", "bytes=abc", "nonsense", "bytes="])
def test_malformed_ranges_are_416_not_a_silent_full_file(header):
    assert parse_range(header, len(DATA)) == (None, 416)


def test_empty_file_ignores_ranges():
    assert parse_range("bytes=0-9", 0) == (None, 200)


# --- the two entrypoints must behave identically -------------------------------

def _fixture(tmp_path):
    (tmp_path / "f1.pdf").write_bytes(DATA)
    return tmp_path


def test_wsgi_fixture_honours_suffix_range(tmp_path):
    from stream_service import wsgi

    payload, code, content_range = wsgi._open_fixture(str(_fixture(tmp_path)), "f1", "bytes=-50")
    assert (code, content_range) == (206, "bytes 462-511/512")
    assert payload == DATA[-50:]


def test_wsgi_fixture_rejects_unsatisfiable_range(tmp_path):
    from stream_service import wsgi
    from stream_service.policy import UpstreamError

    with pytest.raises(UpstreamError) as caught:
        wsgi._open_fixture(str(_fixture(tmp_path)), "f1", "bytes=999-")
    assert caught.value.status == 416


def test_asgi_fixture_matches_wsgi(tmp_path):
    """The ASGI path is optional; a host that never runs uvicorn has no FastAPI,
    and this comparison simply does not apply there."""
    pytest.importorskip("fastapi", reason="the ASGI entrypoint is not deployed here")
    from stream_service import app

    payload, code, content_range = app.open_fixture(str(_fixture(tmp_path)), "f1", "bytes=-50")
    assert (code, content_range) == (206, "bytes 462-511/512")
    assert payload == DATA[-50:]
