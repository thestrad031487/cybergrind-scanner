"""Case report: built from plaintext case files only, and safe against
hostile names coming from the scanned machine."""
from __future__ import annotations
import json
from pathlib import Path

from cgscan import report as rp

EVIL = '<script>alert(1)</script>"><img src=x onerror=alert(2)>.exe'


def make_case(tmp_path: Path, *, removed=True, remediated=True, undone=False) -> Path:
    case = tmp_path / "case"
    (case / "quarantine").mkdir(parents=True)
    (case / "remediation").mkdir()
    scan = {
        "scanner": "cybergrind-scanner", "mode": "offline-windows", "started": "2026-11-28T10:00:00+00:00",
        "finished": "2026-11-28T10:01:00+00:00", "verdict": "Malware",
        "summary": {"files": 10, "malware": 2, "suspicious": 0, "skipped": 1},
        "volume": {"fstype": "ntfs3", "source": "/dev/loop0p3", "dirty": False},
        "results": [
            {"path": "/mnt/win/ProgramData/SysCache/svchost.exe", "verdict": "Malware",
             "win_path": "C:\\ProgramData\\SysCache\\svchost.exe",
             "properties": [{"name": "allowlist:nsrl", "weight": "Clean"},
                            {"name": "yara:eicar", "weight": "Malware"}]},
            {"path": "/mnt/win/Users/x/" + EVIL, "verdict": "Malware",
             "win_path": "C:\\Users\\x\\" + EVIL, "properties": [{"name": "yara:eicar", "weight": "Malware"}]},
        ],
        "quarantine": {"archive": str(case / "quarantine/cgq-1.zip"),
                       "quarantined": [{"id": "0001", "win_path": "C:\\ProgramData\\SysCache\\svchost.exe",
                                        "sha256": "ab" * 32, "path": "/mnt/win/ProgramData/SysCache/svchost.exe"}],
                       "not_actioned": [], "failed": []},
        "autoruns": {
            "system": {"computer_name": "DESKTOP-TEST", "windows": "Windows 11 Pro", "build": "26100.1"},
            "hives": {"SOFTWARE": "clean"}, "summary": {"entries": 300},
            "entries": [{"noteworthy": True, "category": "task", "location": "Task:\\SysCacheUpdate",
                         "name": "SysCacheUpdate", "verdict": "Malware", "flags": ["system_name_wrong_dir"],
                         "targets": [{"win_path": "C:\\ProgramData\\SysCache\\svchost.exe", "exists": True}]},
                        {"noteworthy": True, "category": "run_key", "location": "HKU\\x\\Run",
                         "name": EVIL, "verdict": None, "flags": ["double_extension"], "targets": []},
                        {"noteworthy": False, "category": "service", "location": "x", "name": "ok",
                         "verdict": "Clean", "flags": [], "targets": []}],
            "defender_exclusions": [{"type": "paths", "value": "C:\\ProgramData\\SysCache"},
                                    {"type": "paths", "value": "C:\\Users\\x\\Downloads"}]},
    }
    (case / "scan-20261128T100000Z.json").write_text(json.dumps(scan))
    if removed:
        (case / "quarantine/cgq-1.zip.log.jsonl").write_text(
            json.dumps({"action": "created"}) + "\n" + json.dumps({"action": "removed", "id": "0001"}) + "\n")
    if remediated:
        rec = {"kind": "remediation", "started": "s", "completed": True,
               "archive": str(case / "remediation/cgr-1.zip"), "system": {},
               "actions": [{"id": "001", "kind": "delete_task", "task": "\\SysCacheUpdate", "status": "verified",
                            "reason": "Task:\\SysCacheUpdate"},
                           {"id": "002", "kind": "delete_value", "hive": "SOFTWARE",
                            "key": "Microsoft\\Windows Defender\\Exclusions\\Paths",
                            "value": "C:\\ProgramData\\SysCache", "status": "verified", "reason": "excl"}]}
        (case / "remediate-20261128T100500Z.json").write_text(json.dumps(rec))
        log = [{"action": "created"}] + ([{"action": "undone"}] if undone else [])
        (case / "remediation/cgr-1.zip.log.jsonl").write_text("\n".join(json.dumps(r) for r in log))
    return case


def test_summary_statuses(tmp_path):
    s = rp.summarise(rp.load_case(make_case(tmp_path)))
    by = {f["win_path"]: f for f in s["findings"]}
    assert by["C:\\ProgramData\\SysCache\\svchost.exe"]["status"].startswith("removed")
    assert by["C:\\ProgramData\\SysCache\\svchost.exe"]["rules"] == ["yara:eicar"], "allowlist hit isn't a reason"
    assert by["C:\\Users\\x\\" + EVIL]["status"] == "left on disk"
    assert [x["removed"] for x in s["exclusions"]] == [True, False]
    assert s["system"]["computer_name"] == "DESKTOP-TEST"
    happened, todo = rp.plain_summary(s)
    assert happened[0] == "Found 2 malicious files."
    assert any("still on the disk" in t for t in todo)
    assert any("Downloads" in t for t in todo)
    assert any("Change passwords" in t for t in todo)


def test_quarantined_but_not_removed(tmp_path):
    s = rp.summarise(rp.load_case(make_case(tmp_path, removed=False, remediated=False)))
    f = [f for f in s["findings"] if "SysCache" in f["win_path"]][0]
    assert f["status"] == "quarantined (original still on disk)"
    assert s["actions"] == []


def test_undone_is_reported(tmp_path):
    s = rp.summarise(rp.load_case(make_case(tmp_path, undone=True)))
    happened, _ = rp.plain_summary(s)
    assert any("undone" in h for h in happened)


def test_hostile_names_are_inert(tmp_path):
    html = rp.render(rp.summarise(rp.load_case(make_case(tmp_path))))
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "onerror=alert" not in html.replace("onerror=alert(2)&gt;", "")  # only as escaped text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "default-src 'none'" in html, "CSP blocks scripts, images and network"
    assert "<wbr>" in html


def test_cli_writes_private_file(tmp_path, capsys):
    case = make_case(tmp_path)
    assert rp.cli_main([str(case)]) == 0
    out = case / "report.html"
    assert out.exists() and (out.stat().st_mode & 0o777) == 0o600
    assert "DESKTOP-TEST" in out.read_text()
    assert rp.cli_main([str(tmp_path / "nope")]) == 2


def test_autorun_signatures_shown_and_escaped(tmp_path):
    case = make_case(tmp_path)
    scan_file = case / "scan-20261128T100000Z.json"
    d = json.loads(scan_file.read_text())
    entries = d["autoruns"]["entries"]
    entries[0]["targets"][0]["signature"] = {"status": "unsigned", "signer": "", "how": ""}
    entries.append({"noteworthy": True, "category": "run_key", "location": "HKU\\x\\Run",
                    "name": "Helper", "verdict": None, "flags": ["fake"],
                    "targets": [{"win_path": "C:\\Users\\x\\h.exe", "exists": True,
                                 "signature": {"status": "fake", "signer": "<b>Microsoft</b>",
                                               "how": "embedded\"><script>"}}]})
    scan_file.write_text(json.dumps(d))
    html = rp.render(rp.summarise(rp.load_case(case)))
    assert '<span class="bad">unsigned</span>' in html
    assert "fake Microsoft signature (&lt;b&gt;Microsoft&lt;/b&gt;)" in html
    assert "<script" not in html.lower() and "<b>Microsoft" not in html
