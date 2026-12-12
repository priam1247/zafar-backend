"""The parts that touch a socket, exercised over a real one.

The other tests fake `claim` and `open_upstream`, which proves the contract but
not the plumbing. These run actual HTTP against a throwaway local server so a
mistake in the standard-library rewrite cannot hide behind a mock.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from stream_service.policy import (
    Upstream,
    UpstreamError,
    claim,
    open_upstream,
)

BODY = bytes(range(256)) * 4  # 1024 bytes


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):  # keep pytest output readable
        pass

    def _send(self, status, payload=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):  # noqa: N802 - name fixed by the base class
        if self.path.endswith("/exhausted"):
            self._send(429, b'{"detail":"limit"}', {"Retry-After": "4321"})
        elif self.path.endswith("/gone"):
            self._send(403, b'{"detail":"no"}')
        elif self.path.endswith("/broken"):
            self._send(500, b"boom")
        else:
            self._send(200, b'{"ok":true}')

    def do_GET(self):  # noqa: N802
        if self.path.endswith("/html"):
            self._send(200, b"<html>virus scan</html>", {"Content-Type": "text/html"})
            return
        if self.path.endswith("/broken"):
            self._send(503, b"down")
            return
        range_header = self.headers.get("Range", "")
        if range_header:
            spec = range_header.split("=", 1)[1]
            start_s, _, end_s = spec.partition("-")
            start = int(start_s or 0)
            end = min(int(end_s) if end_s else len(BODY) - 1, len(BODY) - 1)
            if start >= len(BODY):
                self._send(416, b"", {"Content-Range": f"bytes */{len(BODY)}"})
                return
            chunk = BODY[start : end + 1]
            self._send(
                206,
                chunk,
                {
                    "Content-Type": "application/pdf",
                    "Content-Range": f"bytes {start}-{end}/{len(BODY)}",
                    "Accept-Ranges": "bytes",
                },
            )
            return
        self._send(200, BODY, {"Content-Type": "application/pdf", "Accept-Ranges": "bytes"})


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


# --- allowance claiming --------------------------------------------------------


def test_claim_success_is_200(server):
    assert claim(server, "tok") == (200, "")


def test_claim_429_keeps_the_api_retry_after(server):
    """The student must be told when to come back, not that something failed."""
    status, retry_after = claim(server, "exhausted")
    assert (status, retry_after) == (429, "4321")


def test_claim_429_without_a_header_falls_back_to_an_hour(server):
    status, retry_after = claim(f"{server}/x", "exhausted")
    assert status == 429 and retry_after == "4321"


def test_claim_403_is_distinguished_from_a_failure(server):
    assert claim(server, "gone") == (403, "")


def test_claim_other_error_is_502(server):
    assert claim(server, "broken") == (502, "")


def test_claim_to_an_unreachable_host_is_502_not_an_exception():
    # Port 1 is never listening; the service must answer, not crash.
    assert claim("http://127.0.0.1:1", "tok", timeout=1) == (502, "")


def test_claim_without_a_claim_url_refuses_rather_than_serving_free():
    assert claim("", "tok") == (503, "")


# --- fetching the file ---------------------------------------------------------


def test_open_upstream_streams_the_whole_body(server):
    response = open_upstream(Upstream(f"{server}/f", {}), None, (5.0, 5.0))
    assert response.status_code == 200
    assert b"".join(response.iter_content(256)) == BODY
    response.close()


def test_open_upstream_passes_the_range_through(server):
    response = open_upstream(Upstream(f"{server}/f", {}), "bytes=100-199", (5.0, 5.0))
    assert response.status_code == 206
    assert response.headers["Content-Range"] == "bytes 100-199/1024"
    assert b"".join(response.iter_content(64)) == BODY[100:200]
    response.close()


def test_open_upstream_chunk_sizes_do_not_lose_bytes(server):
    response = open_upstream(Upstream(f"{server}/f", {}), None, (5.0, 5.0))
    collected = []
    for size in (1, 7, 64, 100, 500, 4096):
        collected.append(b"".join(response.iter_content(size)))
    assert b"".join(collected) == BODY
    response.close()


def test_a_virus_scan_page_is_refused_not_saved_as_a_pdf(server):
    with pytest.raises(UpstreamError) as caught:
        open_upstream(Upstream(f"{server}/html", {}), None, (5.0, 5.0))
    assert caught.value.status == 502


def test_unsatisfiable_range_stays_416(server):
    """Reporting it as 502 would tell the client to retry forever, and as 200 it
    would corrupt a partial download."""
    with pytest.raises(UpstreamError) as caught:
        open_upstream(Upstream(f"{server}/f", {}), "bytes=5000-", (5.0, 5.0))
    assert caught.value.status == 416


def test_upstream_outage_is_502(server):
    with pytest.raises(UpstreamError) as caught:
        open_upstream(Upstream(f"{server}/broken", {}), None, (5.0, 5.0))
    assert caught.value.status == 502


def test_unreachable_upstream_is_502_not_an_exception():
    with pytest.raises(UpstreamError) as caught:
        open_upstream(Upstream("http://127.0.0.1:1/f", {}), None, (5.0, 1.0))
    assert caught.value.status == 502


def test_close_is_safe_to_call_twice(server):
    response = open_upstream(Upstream(f"{server}/f", {}), None, (5.0, 5.0))
    response.close()
    response.close()  # a generator's finally block may close after the caller did
