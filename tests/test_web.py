"""Local web UI (read-only half). Runs a real server on a free port."""
from __future__ import annotations
import http.client
import threading
from pathlib import Path

import pytest

from cgscan import web
from tests.test_report import EVIL, make_case


@pytest.fixture
def server(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()
    case = make_case(tmp_path)              # tmp_path/case
    case.rename(root / "laptop1")
    (root / "empty-folder").mkdir()         # not a case: no records
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "scan-1.json").write_text("{}")
    (root / "linked").symlink_to(outside)   # symlinked case: refused
    httpd, url = web.make_server(root, port=0, token="T" * 43)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield httpd, root
    httpd.shutdown()
    httpd.server_close()


def req(httpd, path, *, method="GET", cookie=True, host=None, body=None):
    port = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": host or f"127.0.0.1:{port}"}
    if cookie:
        headers["Cookie"] = f"{web.COOKIE}={'T' * 43}"
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    data = r.read().decode("utf-8", "replace")
    c.close()
    return r, data


def test_binds_loopback_only(server):
    httpd, _ = server
    assert httpd.server_address[0] == "127.0.0.1"


def test_token_then_cookie(server):
    httpd, _ = server
    r, _ = req(httpd, "/", cookie=False)
    assert r.status == 403
    r, _ = req(httpd, "/?token=wrong", cookie=False)
    assert r.status == 403
    r, _ = req(httpd, "/?token=" + "T" * 43, cookie=False)
    assert r.status == 303 and r.getheader("Location") == "/"
    sc = r.getheader("Set-Cookie")
    assert "HttpOnly" in sc and "SameSite=Strict" in sc
    r, body = req(httpd, "/")
    assert r.status == 200 and "laptop1" in body


def test_host_header_checked(server):
    httpd, _ = server
    r, _ = req(httpd, "/", host="evil.example:80")
    assert r.status == 421, "DNS rebinding: foreign Host refused even with a valid cookie"
    r, _ = req(httpd, "/", host=f"localhost:{httpd.server_address[1]}")
    assert r.status == 200


def test_security_headers(server):
    httpd, _ = server
    r, _ = req(httpd, "/")
    assert "default-src 'none'" in r.getheader("Content-Security-Policy")
    assert r.getheader("X-Frame-Options") == "DENY"
    assert r.getheader("Cache-Control") == "no-store"
    assert r.getheader("Referrer-Policy") == "same-origin", "no-referrer makes browsers send Origin: null"


def test_case_list_and_report(server):
    httpd, _ = server
    _, body = req(httpd, "/")
    assert "laptop1" in body and "DESKTOP-TEST" in body
    assert "empty-folder" not in body and "linked" not in body
    r, body = req(httpd, "/case/laptop1")
    assert r.status == 200 and "Cleanup report" in body and "All cases" in body
    assert "<script" not in body.lower() and "&lt;script&gt;" in body


def test_refuses_traversal_and_links(server):
    httpd, _ = server
    for path in ("/case/linked", "/case/..", "/case/%2e%2e", "/case/laptop1/file/..%2f..%2fetc%2fpasswd",
                 "/case/laptop1/file/../scan-x.json", "/case/laptop1/file/quarantine/cgq-1.zip",
                 "/case/nope", "/etc/passwd"):
        r, _ = req(httpd, path)
        assert r.status == 404, path


def test_files_view(server):
    httpd, root = server
    r, body = req(httpd, "/case/laptop1/files")
    assert r.status == 200 and "scan-20261128T100000Z.json" in body
    r, body = req(httpd, "/case/laptop1/file/scan-20261128T100000Z.json")
    assert r.status == 200 and "&lt;script&gt;" in body and "<script" not in body.lower()
    r, body = req(httpd, "/case/laptop1/file/quarantine/cgq-1.zip.log.jsonl")
    assert r.status == 200 and "removed" in body


def test_other_write_methods_refused(server):
    httpd, _ = server
    for m in ("PUT", "DELETE", "PATCH"):
        r, _ = req(httpd, "/case/laptop1", method=m, body=b"x")
        assert r.status == 405, m
