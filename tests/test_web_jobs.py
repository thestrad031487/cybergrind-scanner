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
    httpd.mounts = mounts   # tests change volume states in place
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


# --- cleanup: plan, apply, delete originals, undo -----------------------------------

FP = "c0ffee" + "0" * 58


def save_plan(case, root_path, *, fp=FP, actions=None, include_suspicious=False):
    """A plan as `remediate --dry-run --case` saves it, newer than any run record."""
    import json, os
    for r in case.glob("remediate-*.json"):
        os.utime(r, (1, 1))
    d = case / "plans"
    d.mkdir(exist_ok=True)
    acts = actions if actions is not None else [
        {"id": "001", "kind": "delete_value", "hive": "NTUSER:logan",
         "key": r"Software\Microsoft\Windows\CurrentVersion\Run", "value": "Updater",
         "reason": "Run 'Updater' -> C:\\x\\updater.exe (Malware)"},
        {"id": "002", "kind": "manual", "reason": "AppInit_DLLs: not automated"}]
    p = d / "plan-20261206T120000000000Z.json"
    p.write_text(json.dumps({"kind": "remediation-plan", "created": "2026-12-06T12:00:00+00:00",
                             "root": str(root_path), "include_suspicious": include_suspicious,
                             "fingerprint": fp, "actions": acts}))
    return p


def apply_form(httpd, **over):
    return {"csrf": csrf_of(httpd), "fingerprint": FP, "confirm": "remediate",
            "password": PW, "password2": PW, **over}


def test_plan_runs_a_dry_run(ui):
    httpd, root, ro, _, runner = ui
    r, _ = post(httpd, "/case/laptop1/plan", {"csrf": csrf_of(httpd), "volume": str(ro),
                                              "include_suspicious": "1"})
    assert r.status == 303
    rec = wait_done(runner, root, "laptop1")
    assert rec["kind"] == "remediate_plan" and not rec["writes"]
    assert rec["argv"] == ["remediate", str(ro), "--case", str(root / "laptop1"),
                           "--include-suspicious", "--dry-run"]
    assert post(httpd, "/case/laptop1/plan", {"csrf": csrf_of(httpd), "volume": "/"})[0].status == 409


def test_case_page_shows_plan_and_apply(ui):
    httpd, root, ro, rw, _ = ui
    _, body = req(httpd, "/case/laptop1")
    assert "Clean up" in body and "No plan yet" in body
    save_plan(root / "laptop1", rw, actions=[{"id": "001", "kind": "delete_value", "hive": "SOFTWARE",
                                              "key": "<script>alert(1)</script>", "value": "v",
                                              "reason": "<img src=x onerror=alert(1)>"}])
    _, body = req(httpd, "/case/laptop1")
    assert "sha256:" + FP in body and f'name="fingerprint" value="{FP}"' in body
    assert "<script>alert" not in body and "<img src=x" not in body and "&lt;script&gt;" in body
    form = body[body.index('action="/case/laptop1/remediate"'):]
    assert "Apply 1 change(s)</button>" in form[:form.index("</form>")], "enabled: rw, clean, idle"


def test_apply_checks_then_runs_with_expect_plan(ui):
    httpd, root, ro, rw, runner = ui
    case = root / "laptop1"
    assert post(httpd, "/case/laptop1/remediate", apply_form(httpd))[0].status == 409, "no plan yet"
    save_plan(case, rw)
    for over, msg in (({"fingerprint": "ab" * 32}, "newest plan"), ({"confirm": "yes"}, "Type remediate"),
                      ({"password": "short", "password2": "short"}, "at least"),
                      ({"password2": PW + "x"}, "match")):
        r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd, **over))
        assert r.status == 409 and msg in body, over
    assert not [j for j in jobs.list_jobs(case)], "nothing started"
    r, _ = post(httpd, "/case/laptop1/remediate", apply_form(httpd, confirm=" Remediate "))
    assert r.status == 303
    rec = wait_done(runner, root, "laptop1")
    assert rec["kind"] == "remediate" and rec["writes"]
    assert rec["argv"] == ["remediate", str(rw), "--case", str(case), "--expect-plan", FP, "--yes"]
    log, _ = jobs.read_log(case, rec["id"])
    assert "haspw True" in log
    for f in case.rglob("*"):
        if f.is_file():
            assert PW not in f.read_text(errors="replace"), f


def test_apply_refused_on_unready_volume(ui):
    httpd, root, ro, rw, _ = ui
    case = root / "laptop1"
    save_plan(case, ro)
    _, body = req(httpd, "/case/laptop1")
    form = body[body.index('action="/case/laptop1/remediate"'):]
    form = form[:form.index("</form>")]
    assert "read-only" in form and "disabled>" in form
    r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd))
    assert r.status == 409 and "read-only" in body
    save_plan(case, rw)
    m = next(x for x in httpd.mounts if x["path"] == str(rw))
    for dirty, msg in ((True, "dirty"), (None, "sudo")):
        m["dirty"] = dirty
        r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd))
        assert r.status == 409 and msg in body, dirty
    m["dirty"] = False
    (rw / "hiberfil.sys").write_bytes(b"hibr" + b"\0" * 12)
    r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd))
    assert r.status == 409 and "hibernated" in body
    (rw / "hiberfil.sys").write_bytes(b"\0" * 16)
    httpd.mounts.remove(m)
    r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd))
    assert r.status == 409 and "mounted any more" in body
    assert not jobs.list_jobs(case)


def test_stale_or_empty_plan_refused(ui):
    httpd, root, _, rw, _ = ui
    case = root / "laptop1"
    save_plan(case, rw, actions=[{"id": "001", "kind": "manual", "reason": "by hand"}])
    assert "Nothing to apply" in req(httpd, "/case/laptop1")[1]
    assert post(httpd, "/case/laptop1/remediate", apply_form(httpd))[0].status == 409
    save_plan(case, rw)
    (case / "remediate-29991231T000000Z.json").write_text("{}")   # a run after the plan
    _, body = req(httpd, "/case/laptop1")
    assert "ran after this plan" in body and 'action="/case/laptop1/remediate"' not in body
    r, body = post(httpd, "/case/laptop1/remediate", apply_form(httpd))
    assert r.status == 409 and "ran after this plan" in body


def test_delete_originals_and_undo(ui, monkeypatch):
    httpd, root, ro, rw, runner = ui
    case = root / "laptop1"
    (case / "quarantine" / "cgq-1.zip").write_bytes(b"zip")
    (case / "remediation" / "cgr-1.zip").write_bytes(b"zip")
    _, body = req(httpd, "/case/laptop1")
    assert "cgq-1.zip" in body and "cgr-1.zip" in body and "Type <b>delete</b>" in body
    base = {"csrf": csrf_of(httpd), "volume": str(rw), "password": "pw"}
    for path, extra, msg in (
            ("qremove", {"archive": "cgq-1.zip", "confirm": "remove"}, "Type delete"),
            ("qremove", {"archive": "../cgr-1.zip", "confirm": "delete"}, "No such"),
            ("qremove", {"archive": "cgr-1.zip", "confirm": "delete"}, "No such"),
            ("qremove", {"archive": "cgq-1.zip", "confirm": "delete", "volume": str(ro)}, "read-only"),
            ("qremove", {"archive": "cgq-1.zip", "confirm": "delete", "password": ""}, "password"),
            ("undo", {"archive": "cgq-1.zip", "confirm": "undo"}, "No such")):
        r, body = post(httpd, f"/case/laptop1/{path}", {**base, **extra})
        assert r.status == 409 and msg in body, (path, extra)
    r, _ = post(httpd, "/case/laptop1/qremove", {**base, "archive": "cgq-1.zip", "confirm": "delete"})
    assert r.status == 303
    rec = wait_done(runner, root, "laptop1")
    arc = str((case / "quarantine" / "cgq-1.zip").resolve())
    assert rec["argv"] == ["quarantine", "remove", arc, "--yes", "--root", str(rw)]
    monkeypatch.setenv("FAKE_SLEEP", "2")
    r, _ = post(httpd, "/case/laptop1/undo", {**base, "archive": "cgr-1.zip", "confirm": "undo"})
    job_url = r.getheader("Location")
    _, body = req(httpd, job_url)
    assert "Cancel" not in body, "write jobs can't be cancelled from the UI"
    r, body = post(httpd, "/case/laptop1/qremove", {**base, "archive": "cgq-1.zip", "confirm": "delete"})
    assert r.status == 409 and "is using this volume" in body
    rec = wait_done(runner, root, "laptop1", job_id=job_url.rsplit("/", 1)[1])
    arc = str((case / "remediation" / "cgr-1.zip").resolve())
    assert rec["argv"] == ["remediate", "undo", arc, "--yes", "--root", str(rw)]
    assert "--force" not in rec["argv"]


def test_archive_symlink_ignored(ui, tmp_path):
    httpd, root, _, rw, _ = ui
    case = root / "laptop1"
    (tmp_path / "cgq-evil.zip").write_bytes(b"x")
    (case / "quarantine" / "cgq-evil.zip").symlink_to(tmp_path / "cgq-evil.zip")
    assert "cgq-evil.zip" not in req(httpd, "/case/laptop1")[1]
    r, _ = post(httpd, "/case/laptop1/qremove", {"csrf": csrf_of(httpd), "archive": "cgq-evil.zip",
                                                 "confirm": "delete", "volume": str(rw), "password": "pw"})
    assert r.status == 409


def _linked_scan(case, stamp="20261212T010000Z", archive="cgq-2.zip"):
    """A scan that quarantined into `archive` and found autoruns launching those files."""
    import json
    (case / "quarantine" / archive).write_bytes(b"zip")
    (case / f"scan-{stamp}.json").write_text(json.dumps({
        "mode": "offline-windows-autoruns", "started": "s", "finished": "f", "summary": {}, "results": [],
        "quarantine": {"archive": str(case / "quarantine" / archive), "quarantined": [], "not_actioned": []},
        "autoruns": {"entries": [
            {"location": "HKU\\logan\\Run", "name": "Updater", "verdict": "Malware", "quarantine_ids": ["0001"]},
            {"location": "Task:\\SysCacheUpdate", "name": "SysCacheUpdate", "verdict": "Malware",
             "quarantine_ids": ["0002"]},
            {"location": "HKU\\logan\\Run", "name": "OneDrive", "verdict": None, "quarantine_ids": []}]}}))


def _remediation(case, stamp, *, archive="cgr-2.zip", verified=True, completed=True):
    import json
    (case / "remediation" / archive).write_bytes(b"zip")
    (case / f"remediate-{stamp}.json").write_text(json.dumps({
        "kind": "remediation", "completed": completed, "archive": str(case / "remediation" / archive),
        "actions": [{"id": "001", "kind": "delete_value", "status": "verified" if verified else "failed"}]}))


def test_delete_originals_waits_for_remediation(ui):
    """Deleting quarantined files before remediation would strand their autoruns."""
    httpd, root, _, rw, runner = ui
    case = root / "laptop1"
    _linked_scan(case)
    form = {"csrf": csrf_of(httpd), "volume": str(rw), "password": "pw", "archive": "cgq-2.zip",
            "confirm": "delete"}

    # Blocked: two startup entries still launch the archived files.
    assert web.pending_persistence(case, "cgq-2.zip") == ["HKU\\logan\\Run 'Updater'",
                                                          "Task:\\SysCacheUpdate 'SysCacheUpdate'"]
    _, body = req(httpd, "/case/laptop1")
    assert "2 startup entries still launch these files" in body
    assert "`" not in body.split("Clean up", 1)[1].split("Cleanup report", 1)[0], "no stray backticks"
    r, body = post(httpd, "/case/laptop1/qremove", form)
    assert r.status == 409 and "apply the remediation plan first" in body

    # A remediation from before the scan, an unfinished one, or one with no
    # verified change doesn't count.
    _remediation(case, "20261211T000000Z", archive="cgr-old.zip")
    _remediation(case, "20261212T020000Z", archive="cgr-a.zip", completed=False)
    _remediation(case, "20261212T030000Z", archive="cgr-b.zip", verified=False)
    assert web.pending_persistence(case, "cgq-2.zip")

    # Applied after the scan: unblocked.
    _remediation(case, "20261212T040000Z", archive="cgr-2.zip")
    assert web.pending_persistence(case, "cgq-2.zip") == []
    r, _ = post(httpd, "/case/laptop1/qremove", form)
    assert r.status == 303
    wait_done(runner, root, "laptop1")

    # Undone: the entries are back, so it blocks again.
    (case / "remediation" / "cgr-2.zip.log.jsonl").write_text('{"action": "created"}\n{"action": "undone"}\n')
    assert web.pending_persistence(case, "cgq-2.zip")
    r, body = post(httpd, "/case/laptop1/qremove", form)
    assert r.status == 409


def test_archives_without_linked_autoruns_are_not_blocked(ui):
    httpd, root, *_ = ui
    case = root / "laptop1"
    (case / "quarantine" / "cgq-3.zip").write_bytes(b"zip")       # no scan made it
    assert web.pending_persistence(case, "cgq-3.zip") == []
    assert web.pending_persistence(case, "cgq-1.zip") == [], "make_case's autoruns link no quarantine ids"
