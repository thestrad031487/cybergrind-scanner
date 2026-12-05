"""Web UI write path, part 2: scan/report/cancel through forms. Uses a fake
CLI and a fake mount list; the real CLI is covered by test_jobs."""
from __future__ import annotations
import re
import sys
import textwrap
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

from cgscan import jobs, web
from tests.test_report import make_case
from tests.test_web import req

FAKE = textwrap.dedent("""
    import os, sys, time
    print("args", sys.argv[1:], flush=True)
    print("haspw", bool(os.environ.get("CGSCAN_QUARANTINE_PASS")), flush=True)
    if os.environ.get("FAKE_SLEEP"):
        time.sleep(float(os.environ["FAKE_SLEEP"]))
    sys.exit(30)
""")
PW = "correct horse battery"


@pytest.fixture
def ui(tmp_path, monkeypatch):
    root = tmp_path / "cases"
    root.mkdir()
    make_case(tmp_path).rename(root / "laptop1")
    ro = tmp_path / "win-ro"
    rw = tmp_path / "win-rw"
    ro.mkdir(); rw.mkdir()
    mounts = [{"path": str(ro), "fstype": "ntfs3", "source": "/dev/loop0p3", "rw": False, "dirty": False},
              {"path": str(rw), "fstype": "ntfs3", "source": "/dev/loop1p3", "rw": True, "dirty": False}]
    fake = tmp_path / "fakecli.py"
    fake.write_text(FAKE)
    runner = jobs.Runner(root / web.LOCK_DIR, cli=[sys.executable, str(fake)])
    httpd, _ = web.make_server(root, port=0, token="T" * 43, runner=runner, mounts_fn=lambda: mounts)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd, root, ro, rw, runner
    httpd.shutdown(); httpd.server_close()


def csrf_of(httpd):
    _, body = req(httpd, "/")
    return re.search(r'name="csrf" value="([^"]+)"', body).group(1)


def post(httpd, path, fields, *, origin=True, ctype="application/x-www-form-urlencoded"):
    import http.client
    port = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": f"127.0.0.1:{port}", "Cookie": f"{web.COOKIE}={'T' * 43}", "Content-Type": ctype}
    if origin is True:
        headers["Origin"] = f"http://127.0.0.1:{port}"
    elif origin:
        headers["Origin"] = origin
    body = urlencode(fields).encode()
    c.request("POST", path, body=body, headers=headers)
    r = c.getresponse()
    data = r.read().decode()
    c.close()
    return r, data


def wait_done(runner, root, case, timeout=15, job_id=None):
    t = time.time()
    while time.time() - t < timeout:
        recs = jobs.list_jobs(root / case)
        if job_id:
            recs = [r for r in recs if r["id"] == job_id]
        if recs and recs[0]["state"] != "running":
            return recs[0]
        time.sleep(0.1)
    raise AssertionError("job didn't finish")


def test_pages_dont_null_the_origin(ui):
    """Regression: a no-referrer policy makes real browsers post 'Origin: null'."""
    httpd, *_ = ui
    for path in ("/", "/case/laptop1"):
        r, body = req(httpd, path)
        assert r.getheader("Referrer-Policy") == "same-origin"
        assert 'content="no-referrer"' not in body, path
    assert post(httpd, "/new", {"csrf": csrf_of(httpd)}, origin="null")[0].status == 403


def test_post_guards(ui):
    httpd, root, ro, *_ = ui
    good = {"csrf": csrf_of(httpd), "case": "x1", "volume": str(ro)}
    assert post(httpd, "/new", good, origin=False)[0].status == 403, "no Origin"
    assert post(httpd, "/new", good, origin="http://evil.example")[0].status == 403
    assert post(httpd, "/new", {**good, "csrf": "nope"})[0].status == 403
    assert post(httpd, "/new", good, ctype="text/plain")[0].status == 400
    assert not (root / "x1").exists(), "nothing created by a refused request"


def test_new_case_runs_scan(ui):
    httpd, root, ro, _, runner = ui
    r, _ = post(httpd, "/new", {"csrf": csrf_of(httpd), "case": "moms-pc", "volume": str(ro),
                                "depth": "autoruns-only"})
    assert r.status == 303 and r.getheader("Location").startswith("/case/moms-pc/job/")
    rec = wait_done(runner, root, "moms-pc")
    assert rec["state"] == "done" and rec["exit_code"] == 30
    assert rec["argv"][:2] == [str(ro), "--windows"] and "--autoruns-only" in rec["argv"]
    assert "--allow-rw" not in rec["argv"] and "--quarantine" not in rec["argv"]
    assert (root / "moms-pc").stat().st_mode & 0o777 == 0o700
    r, body = req(httpd, r.getheader("Location"))
    assert r.status == 200 and "Malware found" in body and 'http-equiv="refresh"' not in body


def test_volume_and_password_rules(ui):
    httpd, root, ro, rw, runner = ui
    c = csrf_of(httpd)
    r, body = post(httpd, "/new", {"csrf": c, "case": "a1", "volume": "/etc"})
    assert r.status == 409 and "mounted Windows volumes" in body
    r, body = post(httpd, "/new", {"csrf": c, "case": "a2", "volume": str(rw)})
    assert r.status == 409 and "read-write" in body
    for pw, pw2, msg in (("short", "short", "at least"), (PW, PW + "x", "match")):
        r, body = post(httpd, "/new", {"csrf": c, "case": "a3", "volume": str(rw), "allow_rw": "1",
                                       "quarantine": "1", "password": pw, "password2": pw2})
        assert r.status == 409 and msg in body
    for bad in ("../x", ".hidden", "a b", "a/b", "x" * 65, ""):
        assert post(httpd, "/new", {"csrf": c, "case": bad, "volume": str(ro)})[0].status == 409, bad
    assert post(httpd, "/new", {"csrf": c, "case": "laptop1", "volume": str(ro)})[0].status == 409
    assert sorted(p.name for p in root.iterdir() if not p.name.startswith(".")) == ["laptop1"]


def test_quarantine_password_goes_only_to_child(ui):
    httpd, root, _, rw, runner = ui
    r, _ = post(httpd, "/new", {"csrf": csrf_of(httpd), "case": "q1", "volume": str(rw), "allow_rw": "1",
                                "quarantine": "1", "password": PW, "password2": PW})
    assert r.status == 303
    rec = wait_done(runner, root, "q1")
    assert "--quarantine" in rec["argv"] and "--allow-rw" in rec["argv"]
    log, _ = jobs.read_log(root / "q1", rec["id"])
    assert "haspw True" in log
    for p in (root / "q1").rglob("*"):
        if p.is_file():
            assert PW not in p.read_text(errors="replace"), p


def test_rescan_report_and_cancel(ui, monkeypatch):
    httpd, root, ro, _, runner = ui
    c = csrf_of(httpd)
    r, _ = post(httpd, "/case/laptop1/report", {"csrf": c})
    assert r.status == 303
    assert wait_done(runner, root, "laptop1")["argv"] == ["report", str(root / "laptop1")]
    monkeypatch.setenv("FAKE_SLEEP", "30")
    r, _ = post(httpd, "/case/laptop1/scan", {"csrf": c, "volume": str(ro)})
    job_url = r.getheader("Location")
    _, body = req(httpd, job_url)
    assert 'http-equiv="refresh"' in body and "Cancel" in body
    r, _ = post(httpd, "/case/laptop1/scan", {"csrf": c, "volume": str(ro)})
    assert r.status == 409, "one job per volume"
    job_id = job_url.rsplit("/", 1)[1]
    assert post(httpd, f"/case/laptop1/job/{job_id}/cancel", {"csrf": c})[0].status == 303
    assert wait_done(runner, root, "laptop1", job_id=job_id)["state"] == "cancelled"


def test_case_page_shows_forms_and_jobs(ui):
    httpd, *_ = ui
    r, body = req(httpd, "/case/laptop1")
    assert r.status == 200 and "Scan again" in body and "Save report.html" in body and "Jobs" in body
    assert "<script" not in body.lower()


def test_windows_mounts_filters(tmp_path):
    win = tmp_path / "win"
    (win / "Windows" / "System32" / "config").mkdir(parents=True)
    other = tmp_path / "data"
    other.mkdir()
    info = (f"1 0 0:1 / {win} rw - ntfs3 /dev/loop0p3 rw\n"
            f"2 0 0:2 / {other} rw - ntfs3 /dev/loop0p4 rw\n"
            f"3 0 0:3 / / rw - btrfs /dev/nvme0n1p2 rw\n")
    m = web.windows_mounts(info)
    assert [x["path"] for x in m] == [str(win)] and m[0]["rw"] and m[0]["dirty"] is False
