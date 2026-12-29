"""Tests for the Drive -> Drime copy job.

The transport is faked at the `_open` seam, so these run offline: they pin
the RS256 signing math against a real RSA key, the Drive walker (pagination,
subfolders, Google-native skips), Drime's simple and multipart upload shapes,
duplicate skipping, and the job state a browser/curl status check reads.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import urllib.error
import urllib.parse
from types import SimpleNamespace

import pytest

from panel_downloader import drive_copy
from panel_downloader.drive_copy import CopyError

# Throwaway test key, generated for this suite only. Never a real credential.
TEST_PEM = '-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCpawqVELkqLWiG\nAkhMDMkHVouKq1QcZgXU0SKsuvrhSroXAvN+rRVI/u3BUwe/iWKaLOQS+eWA0P+E\n+EgdNkgoAAoXNLGXGpMhYpYsSktkBIQToZPAMmuI6618ds94Ozp/uc95F6IKveKF\nUvGNdbPyJav3jyxQfzWnEvWDUXSgxZLlzPBtKpihfz6VQdprCUgzEvLXqZPqg31o\ngjT6DdE09zWzkuQskc8cgcodH6i/ZcThYNj8u4uDBNcz+pVi6gwIaLNuuEfc3aru\nXaat0PZZi784z1pNwTp1oPlI09ctnro3VXMwqtKFYsqCtZiiDTDBC2Q7+M9FENoq\nZImy6dY1AgMBAAECggEAT5aJGKEME4vUbAv7cbqZ39gg4qp874BgIeuDehi2zgqg\nZDoPMIXYF3wnLig23hyI1TvcgyuhTMQiHZHTsuFywVPPabpn6T/jOY5KVREr3Jcg\nguZndiVZji+FRxC7g1RztVgRZuYayigNF6vw7Q8L02guIrTAUSqJhmzqKGAmRXX2\nZh6goCONHlMWpGyLkurkJkdWi7vt8WGclpdxq5XtGwdPfWanjZh0YcuqiHTXYmkt\nh/zmSg+1Qhycs7xtkgE1QJJOW0fv5dbsYdNCJne50R4RmiqKpOhxfQeNH8lIUiUZ\nV50wGKr8HRQI4TUCQPTDWYQLhjXwgqcHf+/olyU6awKBgQDq72p0Wvr+rzjYMS1V\nYVrq1qCaym7ccdh+JwWEdNIpSs3GKhot0tP2kO8SdfYk1KxbodGR0UTuOOGgdkhA\nJNZJXyNznFrfnMIwHsaHj3VQUmQPgrFgDsn36EPnRvi0/vNehW4o1nQZvPh2SapJ\n4dZPgzSjy0iV/GHbZ+4xjMH71wKBgQC4m8eG+mp2J7035JvSiNXZJFMBhTdG5TIZ\nuaGSrnzHJG0bkMmfVidQd5VTWfypOGcvF2LSyL82+FfmTWaOJa2w3El+p16Q0TtL\npEJlOrSAPc+WId7tDOVe+BqLXfAR6Qs6EBm1AsrsSS1RTE6TqYbOTCqmfryqWOOp\nV+nwqupc0wKBgQCUwAggKebX0Ovl/qUcdSrSnBhOSbQNwct4fI6CwlC6slE9kjTH\nJMDuUe/9OVEjGsESt49wixbg2oUJSzsN2gUPqbxRnALxqFhPjXzYIh3+QFx4caCL\nGHIKlDZCPm6EcxR2mXcZRkd2cG7Evnmik+pUp9dxiemohYcUG2b2WpAMOwKBgFqF\nyKkfUeTuR5KIvv/VqUb40NsF/7z71j1XEStj9DuSWQ4TSUqgbFbAzLA6h/JSfgZR\naVwCpADIdhGwEoHRaAI5grBgUbahYnoM6aHJz4iyxn/PzAhhMngHIL0GKxodNCwc\niP6BiA+lMluTF1TA5CF0p9VMgCbnv3riaQxiQtmRAoGBANIe1CHsSrpyPmEKv+Vd\nTDwN5Oht/w1NlSKORprjQB1DkcS6WYdjeQxdedvLq9mYgs+PdLsJtTdiM0mA2U/l\nS3FxXSUVzcv7w4tER7l4hFW5FwoPkDCBEeJq+0W/MPxl5uA/k20pvZe+LWgH42uC\nIFRHOkuCL9iBUyrKxj7Ca6Dz\n-----END PRIVATE KEY-----\n'
TEST_SA = json.dumps(
    {"client_email": "copy@test.example", "private_key": TEST_PEM}
)


def config(**overrides):
    values = dict(
        google_service_account_json=TEST_SA,
        drive_root_folder_id="root123",
        drime_api_key="drime-key",
        drime_api_base="https://app.drime.cloud/api/v1",
        drime_workspace_id="0",
        google_api_key="",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def reset_state():
    drive_copy._TOKEN["value"] = ""
    drive_copy._TOKEN["expires_at"] = 0.0
    with drive_copy._state_lock:
        drive_copy._state.update(drive_copy._fresh_state())
    yield


# --- fakes ---------------------------------------------------------------------


class FakeResp:
    def __init__(self, body=b"", status=200, headers=None):
        self._body = body
        self.status = status
        self.headers = headers or {}

    def read(self, size=-1):
        if size is None or size < 0:
            chunk, self._body = self._body, b""
            return chunk
        chunk, self._body = self._body[:size], self._body[size:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


def json_resp(payload, status=200):
    return FakeResp(json.dumps(payload).encode(), status, {})


def install_transport(monkeypatch, routes):
    """routes: list of (needle-in-url, handler(request) -> FakeResp)."""
    calls = []

    def fake_open(request, timeout=None):
        calls.append(request)
        url = request.full_url
        for needle, handler in routes:
            if needle in url:
                return handler(request)
        raise AssertionError(f"unexpected request: {request.get_method()} {url}")

    monkeypatch.setattr(drive_copy, "_open", fake_open)
    return calls


def method_of(request):
    return getattr(request, "method", None) or request.get_method()


def body_json(request):
    return json.loads(request.data.decode())


def token_route(request):
    return json_resp({"access_token": "tok123", "expires_in": 3600})


def drive_pages(pages_by_folder):
    """pages_by_folder: folder_id -> list of page dicts (first page first)."""

    def handler(request):
        params = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        folder = params["q"][0].split("'")[1]
        token = params.get("pageToken", [None])[0]
        pages = pages_by_folder[folder]
        index = 0 if token is None else int(token)
        page = dict(pages[index])
        if index + 1 < len(pages):
            page["nextPageToken"] = str(index + 1)
        return json_resp(page)

    return handler


def file_entry(fid, name, size, mime="application/pdf", modified="2024-01-02T03:04:05.000Z"):
    return {
        "id": fid,
        "name": name,
        "mimeType": mime,
        "size": str(size),
        "modifiedTime": modified,
    }


FOLDER = "application/vnd.google-apps.folder"
NATIVE = "application/vnd.google-apps.document"


# --- RSA signing ---------------------------------------------------------------


def test_rsa_numbers_come_from_the_key():
    n, e, _d = drive_copy.rsa_numbers(TEST_PEM)
    assert n.bit_length() == 2048
    assert e == 65537


def test_rs256_signature_verifies_by_public_exponent():
    n, e, _d = drive_copy.rsa_numbers(TEST_PEM)
    message = b"header.claims"
    signature = drive_copy.rs256_sign(TEST_PEM, message)
    k = (n.bit_length() + 7) // 8
    assert len(signature) == k
    recovered = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    assert recovered[:2] == b"\x00\x01"
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
        message
    ).digest()
    assert recovered.endswith(b"\x00" + digest_info)
    assert set(recovered[2:-len(digest_info) - 1]) == {0xFF}


def test_a_different_message_does_not_verify():
    n, e, _d = drive_copy.rsa_numbers(TEST_PEM)
    signature = drive_copy.rs256_sign(TEST_PEM, b"good")
    k = (n.bit_length() + 7) // 8
    recovered = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    assert not recovered.endswith(hashlib.sha256(b"evil").digest())


def decode_segment(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def test_assertion_claims():
    info = json.loads(TEST_SA)
    assertion = drive_copy.build_assertion(info, now=1700000000)
    header_b64, claims_b64, _sig = assertion.split(".")
    assert decode_segment(header_b64) == {"alg": "RS256", "typ": "JWT"}
    claims = decode_segment(claims_b64)
    assert claims["iss"] == "copy@test.example"
    assert claims["scope"] == "https://www.googleapis.com/auth/drive.readonly"
    assert claims["aud"] == "https://oauth2.googleapis.com/token"
    assert claims["exp"] - claims["iat"] == 3600


# --- token exchange ------------------------------------------------------------


def test_token_is_exchanged_once_and_cached(monkeypatch):
    calls = install_transport(monkeypatch, [("oauth2.googleapis.com/token", token_route)])
    assert drive_copy.google_access_token(TEST_SA, now=1000) == "tok123"
    assert drive_copy.google_access_token(TEST_SA, now=2000) == "tok123"
    assert len(calls) == 1
    form = urllib.parse.parse_qs(calls[0].data.decode())
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    assert form["assertion"][0].count(".") == 2
    # Past the safety margin it exchanges again.
    drive_copy.google_access_token(TEST_SA, now=1000 + 3600)
    assert len(calls) == 2


def test_bad_service_account_json_is_a_copy_error():
    with pytest.raises(CopyError):
        drive_copy.google_access_token("not json", now=1000)
    with pytest.raises(CopyError):
        drive_copy.google_access_token('{"client_email": "x@y.z"}', now=1000)


# --- Drive walker --------------------------------------------------------------


def test_walk_paginates_recurses_and_skips_native(monkeypatch):
    pages = {
        "root123": [
            {
                "files": [
                    file_entry("sub1", "Past Papers", 0, FOLDER),
                    file_entry("f1", "one.pdf", 10),
                ]
            },
            {"files": [file_entry("f2", "two.pdf", 20)]},
        ],
        "sub1": [
            {
                "files": [
                    file_entry("f3", "three.pdf", 30),
                    file_entry("n1", "notes", 0, NATIVE),
                ]
            }
        ],
    }
    install_transport(
        monkeypatch,
        [
            ("oauth2.googleapis.com/token", token_route),
            ("googleapis.com/drive/v3/files?", drive_pages(pages)),
        ],
    )
    files, skipped = drive_copy.walk_drive(TEST_SA, "root123")
    assert {f["relpath"] for f in files} == {"/one.pdf", "/two.pdf", "/Past Papers/three.pdf"}
    assert [s[0] for s in skipped] == ["/Past Papers/notes"]
    three = next(f for f in files if f["name"] == "three.pdf")
    assert three["size"] == 30
    assert three["modified_ms"] == 1704164645000


# --- uploads -------------------------------------------------------------------


def write_tmp(tmp_path, data: bytes):
    path = tmp_path / "current"
    path.write_bytes(data)
    return str(path)


def item_for(name="Book.pdf", size=5, relpath="/Books/Form1/Book.pdf"):
    return {
        "id": "x1",
        "name": name,
        "size": size,
        "mime": "application/pdf",
        "modified_ms": 1704164645000,
        "relpath": relpath,
    }


def test_simple_upload_multipart_shape(monkeypatch, tmp_path):
    captured = {}

    def uploads(request):
        captured["url"] = request.full_url
        captured["body"] = request.data
        captured["auth"] = request.get_header("Authorization")
        captured["ctype"] = request.get_header("Content-type")
        return json_resp({"status": "success", "fileEntry": {"id": 7}})

    install_transport(monkeypatch, [("/uploads", uploads)])
    item = item_for()
    path = write_tmp(tmp_path, b"hello")
    drive_copy._upload_simple(config(), path, item, hashlib.sha256(b"hello").hexdigest())

    body = captured["body"]
    assert captured["url"] == "https://app.drime.cloud/api/v1/uploads"
    assert captured["auth"] == "Bearer drime-key"
    assert b'name="file"; filename="Book.pdf"' in body
    assert b'name="relativePath"\r\n\r\n/Books/Form1/Book.pdf\r\n' in body
    assert b'name="parentId"\r\n\r\n\r\n' in body
    assert b'name="workspaceId"\r\n\r\n0\r\n' in body
    assert hashlib.sha256(b"hello").hexdigest().encode() in body
    assert body.endswith(b"hello\r\n--" + body.split(b"--", 1)[1].split(b"\r\n")[0] + b"--\r\n")


def test_simple_upload_error_surfaces_drime_message_without_key(monkeypatch, tmp_path):
    def uploads(request):
        return json_resp(
            {"status": "error", "message": "quota exceeded for drime-key"}, status=422
        )

    install_transport(monkeypatch, [("/uploads", uploads)])
    with pytest.raises(CopyError) as excinfo:
        drive_copy._upload_simple(config(), write_tmp(tmp_path, b"x"), item_for(), "ab" * 32)
    message = str(excinfo.value)
    assert "422" in message and "quota exceeded" in message
    assert "drime-key" not in message


def test_multipart_flow_sequence_and_payloads(monkeypatch, tmp_path):
    monkeypatch.setattr(drive_copy, "PART_SIZE", 4)
    events = []
    puts = {}

    def create(request):
        events.append(("create", body_json(request)))
        return json_resp(
            {"key": "uploads/uuid-1/uuid-1", "uploadId": "up-1", "status": "success"}
        )

    def sign(request):
        payload = body_json(request)
        events.append(("sign", payload))
        return json_resp(
            {
                "urls": [
                    {"partNumber": n, "url": f"https://storage.test/part{n}"}
                    for n in payload["partNumbers"]
                ],
                "status": "success",
            }
        )

    def put(request):
        events.append(("put", request.full_url))
        puts[request.full_url] = request.data
        return FakeResp(b"", 200, {"ETag": hashlib.md5(request.data).hexdigest()})

    def complete(request):
        events.append(("complete", body_json(request)))
        return json_resp({"location": "https://storage.test/final", "status": "success"})

    def entries(request):
        events.append(("entries", body_json(request)))
        return json_resp({"status": "success", "fileEntry": {"id": 9}})

    install_transport(
        monkeypatch,
        [
            ("storage.test", put),
            ("/s3/multipart/create", create),
            ("batch-sign-part-urls", sign),
            ("/s3/multipart/complete", complete),
            ("/s3/entries", entries),
        ],
    )
    data = b"0123456789"  # 3 parts at PART_SIZE=4
    path = write_tmp(tmp_path, data)
    drive_copy._upload_multipart(config(), path, item_for(size=len(data)), "cd" * 32)

    kinds = [kind for kind, _ in events]
    assert kinds == ["create", "sign", "put", "put", "put", "complete", "entries"]
    create_payload = events[0][1]
    assert create_payload["relativePath"] == "/Books/Form1/Book.pdf"
    assert create_payload["size"] == 10 and create_payload["extension"] == "pdf"
    assert events[1][1] == {
        "key": "uploads/uuid-1/uuid-1",
        "uploadId": "up-1",
        "partNumbers": [1, 2, 3],
    }
    assert b"".join(puts[f"https://storage.test/part{n}"] for n in (1, 2, 3)) == data
    complete_payload = events[5][1]
    assert complete_payload["key"] == "uploads/uuid-1/uuid-1"
    assert complete_payload["parts"] == [
        {"PartNumber": n, "ETag": f'"{hashlib.md5(puts[f"https://storage.test/part{n}"]).hexdigest()}"'}
        for n in (1, 2, 3)
    ]
    entries_payload = events[6][1]
    assert entries_payload["filename"] == "uuid-1"
    assert entries_payload["clientName"] == "Book.pdf"
    assert entries_payload["relativePath"] == "/Books/Form1/Book.pdf"
    assert entries_payload["parentId"] is None


def test_multipart_aborts_when_a_part_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(drive_copy, "PART_SIZE", 4)
    aborted = []

    def create(request):
        return json_resp({"key": "uploads/u/u", "uploadId": "up-9", "status": "success"})

    def sign(request):
        return json_resp(
            {"urls": [{"partNumber": 1, "url": "https://storage.test/p1"}], "status": "success"}
        )

    def put(request):
        raise urllib.error.HTTPError(
            request.full_url, 403, "Forbidden", {}, io.BytesIO(b"denied")
        )

    def abort(request):
        aborted.append(body_json(request))
        return json_resp({"status": "success"})

    install_transport(
        monkeypatch,
        [
            ("storage.test", put),
            ("/s3/multipart/create", create),
            ("batch-sign-part-urls", sign),
            ("/s3/multipart/abort", abort),
        ],
    )
    with pytest.raises(CopyError):
        drive_copy._upload_multipart(config(), write_tmp(tmp_path, b"12345"), item_for(size=5), "")
    assert aborted == [{"key": "uploads/u/u", "uploadId": "up-9"}]


# --- the job -------------------------------------------------------------------


def test_run_copy_end_to_end(monkeypatch, tmp_path):
    monkeypatch.setattr(drive_copy, "PART_SIZE", 4)
    monkeypatch.setattr(drive_copy, "SIMPLE_UPLOAD_MAX", 6)
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.setattr(
        drive_copy.tempfile, "mkdtemp", lambda prefix=None: str(workdir)
    )

    pages = {
        "root123": [
            {
                "files": [
                    file_entry("f-small", "small.pdf", 3),
                    file_entry("f-dup", "dup.pdf", 3),
                    file_entry("f-big", "big.pdf", 10),
                    file_entry("f-native", "doc", 0, NATIVE),
                ]
            }
        ]
    }
    contents = {"f-small": b"abc", "f-dup": b"xyz", "f-big": b"0123456789"}

    def download(request):
        file_id = request.full_url.split("/files/")[1].split("?")[0]
        return FakeResp(contents[file_id], 200, {})

    def validate(request):
        return json_resp({"duplicates": ["/dup.pdf"]})

    def simple(request):
        return json_resp({"status": "success", "fileEntry": {"id": 1}})

    def create(request):
        return json_resp({"key": "uploads/u9/u9", "uploadId": "up9", "status": "success"})

    def sign(request):
        payload = body_json(request)
        return json_resp(
            {
                "urls": [
                    {"partNumber": n, "url": f"https://storage.test/p{n}"}
                    for n in payload["partNumbers"]
                ],
                "status": "success",
            }
        )

    def put(request):
        return FakeResp(b"", 200, {"ETag": hashlib.md5(request.data).hexdigest()})

    def complete(request):
        return json_resp({"location": "x", "status": "success"})

    def entries(request):
        return json_resp({"status": "success", "fileEntry": {"id": 2}})

    install_transport(
        monkeypatch,
        [
            ("oauth2.googleapis.com/token", token_route),
            ("alt=media", download),
            ("googleapis.com/drive/v3/files?", drive_pages(pages)),
            ("storage.test", put),
            ("/uploads/validate", validate),
            ("/s3/multipart/create", create),
            ("batch-sign-part-urls", sign),
            ("/s3/multipart/complete", complete),
            ("/s3/entries", entries),
            ("/uploads", simple),
        ],
    )

    drive_copy._run_copy(config(), "root123", "")
    state = drive_copy.copy_status()
    assert state["running"] is False
    assert state["error"] == ""
    assert state["total"] == 4
    assert state["copied"] == 2  # small via simple, big via multipart
    assert state["skipped"] == 2  # duplicate + Google-native
    assert state["failed"] == 0
    assert state["bytes_done"] == 13
    assert not workdir.exists()  # temp dir cleaned up


def test_duplicate_dict_form_matches_by_stripped_path():
    forms = drive_copy._dup_forms({"name": "x.pdf", "relativePath": "/Past Papers/"})
    assert "Past Papers/x.pdf" in forms


def test_start_copy_guards(monkeypatch):
    with pytest.raises(CopyError):
        drive_copy.start_copy(config(google_service_account_json=""), "root123")
    with pytest.raises(CopyError):
        drive_copy.start_copy(config(drive_root_folder_id=""), "")

    with drive_copy._state_lock:
        drive_copy._state["running"] = True
    assert drive_copy.start_copy(config(), "root123") is False


def test_config_from_reads_copy_settings():
    from panel_downloader.service import config_from

    cfg = config_from(
        env={
            "STREAM_DL_SECRET": "s",
            "CLAIM_URL": "https://api.example.test",
            "DRIME_API_KEY": "k",
            "GOOGLE_SERVICE_ACCOUNT_JSON": '{"type":"service_account"}',
            "DRIVE_ROOT_FOLDER_ID": "folder99",
        },
        env_file="/nonexistent/.env",
    )
    assert cfg.google_service_account_json == '{"type":"service_account"}'
    assert cfg.drive_root_folder_id == "folder99"


# --- API-key mode (public folder, no service-account JSON) ----------------------


def test_walk_with_api_key_sends_key_and_no_bearer(monkeypatch):
    seen = {}
    pages = {"root123": [{"files": [file_entry("f1", "one.pdf", 10)]}]}
    base = drive_pages(pages)

    def handler(request):
        seen["auth"] = request.get_header("Authorization")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        seen["key"] = qs.get("key")
        return base(request)

    install_transport(monkeypatch, [("googleapis.com/drive/v3/files?", handler)])
    files, skipped = drive_copy.walk_drive("", "root123", api_key="testkey")
    assert [f["name"] for f in files] == ["one.pdf"]
    assert seen == {"auth": None, "key": ["testkey"]}


def test_walk_without_any_credential_raises():
    with pytest.raises(CopyError):
        drive_copy.walk_drive("", "root123")


def test_public_download_direct(monkeypatch, tmp_path):
    install_transport(
        monkeypatch,
        [
            (
                "drive.google.com/uc",
                lambda r: FakeResp(b"PDFDATA", 200, {"Content-Type": "application/pdf"}),
            )
        ],
    )
    dest = str(tmp_path / "out")
    size, sha = drive_copy._download_public("f1", dest)
    assert size == 7 and sha == hashlib.sha256(b"PDFDATA").hexdigest()
    assert (tmp_path / "out").read_bytes() == b"PDFDATA"


def test_public_download_follows_confirm_form(monkeypatch, tmp_path):
    page = (
        b'<form method="post" action="https://drive.google.com/uc?export=download&amp;id=f1">'
        b'<input type="hidden" name="id" value="f1">'
        b'<input type="hidden" name="confirm" value="t">'
        b'<input type="hidden" name="uuid" value="u-9"></form>'
    )
    seen = {}

    def first(request):
        return FakeResp(page, 200, {"Content-Type": "text/html; charset=utf-8"})

    def confirm(request):
        seen["method"] = method_of(request)
        seen["form"] = urllib.parse.parse_qs(request.data.decode())
        seen["url"] = request.full_url
        return FakeResp(b"BIGPDF", 200, {"Content-Type": "application/pdf"})

    def router(request):
        return confirm(request) if method_of(request) == "POST" else first(request)

    install_transport(monkeypatch, [("drive.google.com/uc", router)])
    dest = str(tmp_path / "out")
    size, _sha = drive_copy._download_public("f1", dest)
    assert size == 6
    assert seen["form"] == {"id": ["f1"], "confirm": ["t"], "uuid": ["u-9"]}
    assert "export=download&id=f1" in seen["url"]


def test_start_copy_with_api_key_only(monkeypatch):
    monkeypatch.setattr(drive_copy, "_run_copy", lambda *a: None)
    cfg = config(google_service_account_json="", google_api_key="k")
    assert drive_copy.start_copy(cfg, "root123") is True


def test_config_from_reads_google_api_key():
    from panel_downloader.service import config_from

    cfg = config_from(env={"GOOGLE_API_KEY": "key123"}, env_file="/nonexistent/.env")
    assert cfg.google_api_key == "key123"
