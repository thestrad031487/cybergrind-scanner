"""Remediation. Planning and the safety checks run anywhere. The real
round trip (edit hives with hivex, verify, undo) needs hivex's Python
bindings and a copy of a real volume: set CGSCAN_TEST_VOLUME (e.g.
samples/vm107); it's skipped otherwise."""
from __future__ import annotations
import hashlib
import os
import shutil
import struct
from pathlib import Path

import pytest

from cgscan import autoruns as ar
from cgscan import remediate as rm


def entry(category, name, verdict, source, targets=(), location="loc"):
    e = ar.Entry(category, location, name, "cmd", source=source, verdict=verdict)
    e.targets = [ar.Target(t, None, True, "image") for t in targets]
    return e


def report(entries, exclusions=()):
    r = ar.AutorunsReport(entries=list(entries), defender_exclusions=list(exclusions))
    return r


EXCL = [
    {"type": "paths", "value": "C:\\ProgramData\\SysCache", "hive": "SOFTWARE",
     "key": r"Microsoft\Windows Defender\Exclusions\Paths"},
    {"type": "paths", "value": "C:\\Users\\logan\\Downloads", "hive": "SOFTWARE",
     "key": r"Microsoft\Windows Defender\Exclusions\Paths"},
    {"type": "processes", "value": "updater.exe", "hive": "SOFTWARE",
     "key": r"Microsoft\Windows Defender\Exclusions\Processes"},
]


def vm107_like():
    return report([
        entry("run_key", "Updater", "Malware",
              {"hive": "NTUSER:logan", "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
               "value": "Updater"}, [r"C:\Users\logan\AppData\Roaming\Updater\updater.exe"]),
        entry("task", "SysCacheUpdate", "Malware", {"task": r"\SysCacheUpdate", "file": "/x/SysCacheUpdate"},
              [r"C:\ProgramData\SysCache\svchost.exe"]),
        entry("run_key", "SecurityHealth", "Clean",
              {"hive": "SOFTWARE", "key": r"Microsoft\Windows\CurrentVersion\Run", "value": "SecurityHealth"}),
        entry("service", "BadSvc", "Suspicious",
              {"hive": "SYSTEM", "key": r"ControlSet001\Services\BadSvc", "value": "Start"}, [r"C:\x.exe"]),
    ], EXCL)


def test_plan_only_flagged_and_linked_exclusions():
    acts = rm.plan(vm107_like())
    kinds = [(a.kind, a.value or a.task) for a in acts]
    assert kinds == [
        ("delete_value", "Updater"),
        ("delete_task", r"\SysCacheUpdate"),
        ("delete_value", "C:\\ProgramData\\SysCache"),
        ("delete_value", "updater.exe"),
    ], "clean entries, Suspicious entries and unlinked exclusions are left alone"
    assert acts[1].file == "/x/SysCacheUpdate"


def test_plan_options():
    acts = rm.plan(vm107_like(), include_suspicious=True, exclusions="all")
    svc = [a for a in acts if a.key and "BadSvc" in a.key][0]
    assert svc.kind == "set_value" and svc.value == "Start" and svc.data == 4
    assert sum(1 for a in acts if "Exclusions" in (a.key or "")) == 3
    assert not any("Exclusions" in (a.key or "") for a in rm.plan(vm107_like(), exclusions="none"))


def test_plan_winlogon_and_manual():
    r = report([
        entry("winlogon", "Shell", "Malware",
              {"hive": "SOFTWARE", "key": r"Microsoft\Windows NT\CurrentVersion\Winlogon", "value": "Shell"},
              [r"C:\ProgramData\SysCache\svchost.exe"]),
        entry("winlogon", "Shell", "Malware",
              {"hive": "NTUSER:logan", "key": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
               "value": "Shell"}, [r"C:\Users\logan\a.exe"]),
        entry("appinit", "AppInit_DLLs", "Malware", {}, [r"C:\evil.dll"]),
    ])
    a, b, c = rm.plan(r)
    assert a.kind == "set_value" and a.data == "explorer.exe", "machine shell is reset, never deleted"
    assert b.kind == "delete_value" and b.hive == "NTUSER:logan"
    assert c.kind == "manual"


def test_plan_dedupes():
    e = entry("run_key", "U", "Malware", {"hive": "SOFTWARE", "key": "K", "value": "U"}, [r"C:\a.exe"])
    assert len(rm.plan(report([e, e]))) == 1


def test_covers():
    assert rm._covers("C:\\ProgramData\\SysCache\\", r"C:\programdata\syscache\svchost.exe")
    assert not rm._covers("C:\\ProgramData\\Sys", r"C:\ProgramData\SysCache\svchost.exe")


def _hive_header(primary=5, secondary=5, good_checksum=True) -> bytes:
    hdr = bytearray(4096)
    hdr[:4] = b"regf"
    struct.pack_into("<II", hdr, 4, primary, secondary)
    if good_checksum:
        struct.pack_into("<I", hdr, 508, rm.header_checksum(bytes(hdr[:512])))
    return bytes(hdr)


def test_header_state_and_checksum_fix(tmp_path):
    p = tmp_path / "SOFTWARE"
    p.write_bytes(_hive_header(7, 6, good_checksum=False))
    st = rm.header_state(p)
    assert st == {"primary": 7, "secondary": 6, "clean": False, "checksum_ok": False}
    rm.fix_header_checksum(p)
    assert rm.header_state(p)["checksum_ok"]
    (tmp_path / "x").write_bytes(b"nope" + bytes(600))
    with pytest.raises(rm.RemediationError, match="not a registry hive"):
        rm.header_state(tmp_path / "x")


def test_check_volume_refuses_hibernated(tmp_path):
    (tmp_path / "hiberfil.sys").write_bytes(b"HIBR" + bytes(100))
    ar._listing.cache_clear()
    with pytest.raises(rm.RemediationError, match="hibernated"):
        rm.check_volume(tmp_path)
    (tmp_path / "hiberfil.sys").write_bytes(bytes(104))
    rm.check_volume(tmp_path)  # zeroed hiberfil (normal shutdown) is fine


def test_overwrite_in_place_keeps_inode(tmp_path):
    dest, src = tmp_path / "d", tmp_path / "s"
    dest.write_bytes(b"x" * 100)
    src.write_bytes(b"new")
    ino = dest.stat().st_ino
    rm._overwrite_in_place(dest, src)
    assert dest.read_bytes() == b"new" and dest.stat().st_ino == ino
    rm._overwrite_in_place(dest, None)
    assert dest.stat().st_size == 0 and dest.stat().st_ino == ino


def test_require_hivex_message(monkeypatch):
    import builtins
    real = builtins.__import__
    monkeypatch.setattr(builtins, "__import__",
                        lambda n, *a, **k: (_ for _ in ()).throw(ImportError(n)) if n == "hivex" else real(n, *a, **k))
    with pytest.raises(rm.RemediationError, match="python3-hivex"):
        rm.require_hivex()


# --- real hives (optional) -----------------------------------------------------

def _tree_hashes(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


@pytest.mark.skipif(not os.environ.get("CGSCAN_TEST_VOLUME"), reason="set CGSCAN_TEST_VOLUME")
def test_real_round_trip(tmp_path, monkeypatch):
    pytest.importorskip("hivex")
    pytest.importorskip("regipy")
    vol = tmp_path / "vol"
    shutil.copytree(os.environ["CGSCAN_TEST_VOLUME"], vol)
    before = _tree_hashes(vol)
    rep = ar.collect(vol)
    # Mark whatever the planted autoruns launch as Malware, as a scan would.
    for e in rep.entries:
        if e.name in ("Updater", "SysCacheUpdate"):
            e.verdict = "Malware"
    acts = rm.plan(rep)
    assert {a.kind for a in acts} >= {"delete_value", "delete_task"}
    res = rm.apply(vol, rep, acts, b"correct horse battery", tmp_path / "arch")
    assert all(a.status in ("verified", "not_found") for a in res.actions), [a.to_dict() for a in res.actions]
    after = ar.collect(vol)
    assert not any(e.name in ("Updater", "SysCacheUpdate") for e in after.entries)
    for label, path in after.hive_files.items():
        assert rm.header_state(Path(path))["checksum_ok"], label
    rm.undo(Path(res.archive), b"correct horse battery")
    assert _tree_hashes(vol) == before, "undo must restore every byte"
    with pytest.raises(rm.RemediationError, match="changed since remediation"):
        rm.undo(Path(res.archive), b"correct horse battery")


def test_undo_refuses_junction_escape(tmp_path, monkeypatch):
    import json
    from cgscan import quarantine as qt
    root = tmp_path / "vol"
    (root / "Users").mkdir(parents=True)
    outside = tmp_path / "host"
    outside.mkdir()
    (root / "Users" / "logan").symlink_to(outside)
    (outside / "NTUSER.DAT").write_bytes(b"host file")
    archive = tmp_path / "cgr.zip"
    manifest = {"format": rm.FORMAT, "root": str(root), "files": [],
                "hives": {"NTUSER:logan": {"rel": "Users/logan/NTUSER.DAT", "entry": "files/0001.bin",
                                           "sha256_before": "x", "sha256_after": "y", "logs": []}}}
    with qt._open_zip_w(archive, b"correct horse battery") as z:
        z.writestr("manifest.json", json.dumps(manifest))
    with pytest.raises(rm.RemediationError, match="outside the volume"):
        rm.undo(archive, b"correct horse battery", force=True)
    assert (outside / "NTUSER.DAT").read_bytes() == b"host file"


def test_plan_fingerprint():
    a = rm.plan(vm107_like())
    fp = rm.plan_fingerprint(a, include_suspicious=False, exclusions="linked")
    assert len(fp) == 64 and fp == rm.plan_fingerprint(rm.plan(vm107_like()), include_suspicious=False,
                                                        exclusions="linked"), "stable"
    a[0].status, a[0].old = "verified", {"data": "x"}
    assert rm.plan_fingerprint(a, include_suspicious=False, exclusions="linked") == fp, "results don't count"
    assert rm.plan_fingerprint(a, include_suspicious=True, exclusions="linked") != fp
    assert rm.plan_fingerprint(a, include_suspicious=False, exclusions="all") != fp
    a[0].value = "Updater2"
    assert rm.plan_fingerprint(a, include_suspicious=False, exclusions="linked") != fp
    assert rm.plan_fingerprint(a[1:], include_suspicious=False, exclusions="linked") != fp


@pytest.fixture
def stub_collect(monkeypatch):
    """remediate's CLI with the volume reading and scanning stubbed out."""
    import cgscan.cli
    monkeypatch.setattr(ar, "require", lambda: None)
    monkeypatch.setattr(ar, "collect", lambda root, drive="C:": vm107_like())
    monkeypatch.setattr(ar, "link", lambda rep, results: None)
    monkeypatch.setattr(cgscan.cli, "scan_files", lambda *a, **k: [])
    monkeypatch.delenv("CGSCAN_QUARANTINE_PASS", raising=False)


def test_dry_run_saves_plan_and_expect_plan_refuses(tmp_path, stub_collect, capsys):
    import json
    vol, case = tmp_path / "vol", tmp_path / "case"
    vol.mkdir()
    assert rm.cli_main([str(vol), "--case", str(case), "--dry-run"]) == 0
    out = capsys.readouterr().out
    fp = rm.plan_fingerprint(rm.plan(vm107_like()), include_suspicious=False, exclusions="linked")
    assert f"Plan fingerprint: sha256:{fp}" in out
    (saved,) = (case / "plans").glob("plan-*.json")
    assert saved.stat().st_mode & 0o777 == 0o600 and (case / "plans").stat().st_mode & 0o777 == 0o700
    rec = json.loads(saved.read_text())
    assert rec["kind"] == "remediation-plan" and rec["fingerprint"] == fp and rec["root"] == str(vol.resolve())
    assert len(rec["actions"]) == 4 and not list(case.glob("remediate-*.json")), "plans aren't run records"
    # Matching fingerprint on a dry run: fine. Different one: refused, and
    # before any password prompt or volume write.
    assert rm.cli_main([str(vol), "--dry-run", "--expect-plan", "sha256:" + fp]) == 0
    assert rm.cli_main([str(vol), "--dry-run", "--expect-plan", "0" * 64]) == 2
    assert "plan changed since it was reviewed" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        rm.cli_main([str(vol), "--dry-run", "--expect-plan", "nothex"])


def test_apply_refuses_changed_plan_before_password(tmp_path, stub_collect, monkeypatch, capsys):
    vol = tmp_path / "vol"
    vol.mkdir()
    monkeypatch.setattr(rm, "check_volume", lambda root, skip=False: None)
    monkeypatch.setattr(rm, "require_hivex", lambda: None)
    asked = []
    monkeypatch.setattr(rm.qt, "get_password", lambda confirm: asked.append(1) or b"x" * 12)
    monkeypatch.setattr(rm, "apply", lambda *a, **k: pytest.fail("must not apply"))
    assert rm.cli_main([str(vol), "--archive-dir", str(tmp_path / "arch"), "--expect-plan", "1" * 64,
                        "--yes"]) == 2
    assert not asked and "plan changed" in capsys.readouterr().err


def test_hibernated(tmp_path):
    assert rm.hibernated(tmp_path) is False
    (tmp_path / "HIBERFIL.SYS").write_bytes(b"\0\0\0\0" * 4)
    assert rm.hibernated(tmp_path) is False, "zeroed after a full shutdown"
    (tmp_path / "HIBERFIL.SYS").write_bytes(b"HIBR" + b"\0" * 12)
    assert rm.hibernated(tmp_path) is True
