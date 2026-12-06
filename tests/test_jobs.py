"""Job runner: real child processes, using a small fake CLI where the
behaviour needs to be controlled, and the real CLI for one report job."""
from __future__ import annotations
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest

from cgscan import jobs
from tests.test_report import make_case

FAKE = textwrap.dedent("""
    import os, sys, time
    a = sys.argv[1:]
    if "tty" in a:
        try:
            open("/dev/tty"); print("HAS_TTY")
        except OSError:
            print("NO_TTY")
    if "secret" in a:
        v = os.environ.get("CGSCAN_QUARANTINE_PASS", "")
        print("secret-len", len(v))
    if "sleep" in a:
        print("sleeping", flush=True); time.sleep(30)
    print("args", [x for x in a if x.startswith("/") is False])
    sys.exit(int(a[a.index("exit") + 1]) if "exit" in a else 0)
""")


@pytest.fixture
def runner(tmp_path):
    fake = tmp_path / "fakecli.py"
    fake.write_text(FAKE)
    return jobs.Runner(tmp_path / "locks", cli=[sys.executable, str(fake)])


@pytest.fixture
def case(tmp_path):
    c = tmp_path / "case1"
    c.mkdir()
    return c


def run(runner, case, argv, volume=None, **kw):
    j = runner.start(case, ("scan", argv, volume), **kw)
    return runner.wait(j.id, timeout=20)


def test_runs_logs_and_records(runner, case):
    j = run(runner, case, ["exit", "30"])
    assert j.state == "done" and j.exit_code == 30, "a verdict exit code is a finished scan"
    log, nxt = jobs.read_log(case, j.id)
    assert "args" in log and nxt == len(log.encode())
    rec = json.loads((case / "jobs" / f"{j.id}.json").read_text())
    assert rec["state"] == "done" and rec["exit_code"] == 30
    for p in (case / "jobs").iterdir():
        assert p.stat().st_mode & 0o777 == 0o600
    assert run(runner, case, ["exit", "2"]).state == "failed"


def test_no_terminal_for_child(runner, case):
    j = run(runner, case, ["tty"])
    assert "NO_TTY" in jobs.read_log(case, j.id)[0], "CLI prompts must fail, not hang on serve's terminal"


def test_secret_reaches_child_but_is_never_recorded(runner, case, monkeypatch):
    monkeypatch.setenv("CGSCAN_QUARANTINE_PASS", "from-the-server-env")
    j = run(runner, case, ["secret"])
    assert "secret-len 0" in jobs.read_log(case, j.id)[0], "serve's own env value isn't inherited"
    pw = "correct horse battery staple"
    j = run(runner, case, ["secret"], secrets_env={"CGSCAN_QUARANTINE_PASS": pw})
    assert f"secret-len {len(pw)}" in jobs.read_log(case, j.id)[0]
    for p in (case / "jobs").iterdir():
        assert pw not in p.read_text()
    with pytest.raises(jobs.JobError, match="unexpected secret"):
        runner.start(case, ("scan", [], None), secrets_env={"PATH": "x"})


def test_one_job_per_volume(runner, case, tmp_path):
    vol = tmp_path / "vol"
    vol.mkdir()
    j = runner.start(case, ("scan", ["sleep"], vol))
    assert runner.busy(vol) == j.id
    with pytest.raises(jobs.JobError, match="using this volume"):
        runner.start(case, ("scan", [], vol))
    other = jobs.Runner(tmp_path / "locks", cli=runner.cli)   # a second serve process
    with pytest.raises(jobs.JobError, match="another cybergrind-scanner process"):
        other.start(case, ("scan", [], vol))
    assert runner.cancel(j.id)
    assert runner.wait(j.id, timeout=10).state == "cancelled"
    assert runner.busy(vol) is None
    assert run(runner, case, [], vol).state == "done", "lock released after the job"


def test_write_jobs_not_cancellable_from_ui(runner, case, tmp_path):
    vol = tmp_path / "vol"
    vol.mkdir()
    j = runner.start(case, ("remediate", ["sleep"], vol))
    with pytest.raises(jobs.JobError, match="can't be cancelled"):
        runner.cancel(j.id)
    runner.cancel(j.id, allow_writes=True)
    runner.wait(j.id, timeout=10)


def test_orphaned_jobs(case):
    jd = case / "jobs"
    jd.mkdir()
    (jd / "20260101T000000Z-aaaaaa.json").write_text(json.dumps({"id": "x", "state": "running", "pid": 999999}))
    (jd / "20260101T000001Z-bbbbbb.json").write_text(json.dumps({"id": "y", "state": "running", "pid": os.getpid()}))
    states = {r["id"]: r["state"] for r in jobs.list_jobs(case)}
    assert states == {"x": "orphaned", "y": "running"}


def test_builders(tmp_path):
    case = make_case(tmp_path)
    (case / "quarantine" / "cgq-1.zip").write_bytes(b"x")
    vol = tmp_path / "vol"
    vol.mkdir()
    kind, argv, v = jobs.build_scan(case, vol, quarantine=True, drive="d:")
    assert kind == "scan" and argv[:2] == [str(vol), "--windows"] and "--drive" in argv and "D:" in argv
    assert jobs.build_remediate(case, vol, dry_run=True)[1][-1] == "--dry-run"
    fp = "ab" * 32
    kind, argv, _ = jobs.build_remediate(case, vol, dry_run=False, expect_plan=fp.upper())
    assert kind == "remediate" and argv[-3:] == ["--expect-plan", fp, "--yes"] and "--dry-run" not in argv
    for bad in (None, "", "ab" * 31, "zz" * 32, fp + "; rm -rf /"):
        with pytest.raises(jobs.JobError, match="fingerprint"):
            jobs.build_remediate(case, vol, dry_run=False, expect_plan=bad)
    assert jobs.build_quarantine_remove(case, case / "quarantine" / "cgq-1.zip", vol)[1][-2:] == ["--root", str(vol)]
    for bad in (tmp_path / "elsewhere.zip", case / "remediation" / "cgr-1.zip"):
        with pytest.raises(jobs.JobError):
            jobs.build_quarantine_remove(case, bad, None)
    with pytest.raises(jobs.JobError, match="drive"):
        jobs.build_scan(case, vol, drive=r"C:\; rm -rf /")
    with pytest.raises(jobs.JobError, match="absolute"):
        jobs.build_scan(case, Path("relative"))
    with pytest.raises(jobs.JobError):
        jobs.read_log(case, "../../etc/passwd")


def test_real_cli_report_job(tmp_path):
    case = make_case(tmp_path)
    r = jobs.Runner(tmp_path / "locks")
    j = r.start(case, jobs.build_report(case))
    j = r.wait(j.id, timeout=60)
    assert j.state == "done", jobs.read_log(case, j.id)[0]
    assert (case / "report.html").exists()
