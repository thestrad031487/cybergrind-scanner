import json
import os
from pathlib import Path
import pytest
from cgscan import cli
from cgscan.checks import Check
from cgscan.cli import main, scan_files, EXIT_ERROR
from cgscan.core import Property, Verdict
from cgscan.offline import walk_windows_volume, to_windows_path

EICAR = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}"
         r"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def _fake_volume(root: Path) -> Path:
    (root / "Windows" / "System32").mkdir(parents=True)
    (root / "Users" / "bob" / "Downloads").mkdir(parents=True)
    (root / "System Volume Information").mkdir()
    (root / "System Volume Information" / "tracking.log").write_text("x")
    (root / "pagefile.sys").write_bytes(b"\0" * 64)
    (root / "hiberfil.sys").write_bytes(b"\0" * 64)
    (root / "Windows" / "System32" / "notepad.exe").write_bytes(b"MZ clean")
    (root / "Users" / "bob" / "Downloads" / "invoice.com").write_text(EICAR)
    # junction-style link back up the tree; must not be followed
    (root / "Documents and Settings").symlink_to(root / "Users")
    return root


@pytest.fixture
def ro(monkeypatch):
    """Pretend every target is mounted read-only (tmp_path never is)."""
    monkeypatch.setattr(cli, "is_readonly_mount", lambda p: True)


def test_walk_skips_system_files_dirs_and_links(tmp_path):
    vol = _fake_volume(tmp_path)
    w = walk_windows_volume(vol)
    names = sorted(p.name for p in w.files)
    assert names == ["invoice.com", "notepad.exe"]
    assert w.skipped_reasons == {"system_file": 2, "system_dir": 1, "link": 1}
    assert w.skipped == 4


def test_pagefile_only_skipped_at_root(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "pagefile.sys").write_text("not the real one")
    w = walk_windows_volume(tmp_path)
    assert [p.name for p in w.files] == ["pagefile.sys"]


def test_max_size(tmp_path):
    (tmp_path / "big.iso").write_bytes(b"\0" * 2048)
    (tmp_path / "small.txt").write_text("hi")
    w = walk_windows_volume(tmp_path, max_bytes=1024)
    assert [p.name for p in w.files] == ["small.txt"]
    assert w.skipped_reasons == {"too_large": 1}


def test_default_hard_cap_is_well_above_the_big_file_threshold():
    from cgscan import bigfile
    from cgscan.offline import DEFAULT_MAX_MB
    assert DEFAULT_MAX_MB >= 4096 > bigfile.BIG_FILE_MB


def test_to_windows_path(tmp_path):
    p = tmp_path / "Users" / "bob" / "x.exe"
    assert to_windows_path(tmp_path, p) == r"C:\Users\bob\x.exe"
    assert to_windows_path(tmp_path, p, "D:") == r"D:\Users\bob\x.exe"


def test_refuses_read_write_mount(tmp_path, capsys):
    code = main([str(tmp_path), "--windows", "--json"])
    assert code == EXIT_ERROR
    assert "read-write" in json.loads(capsys.readouterr().out)["error"]


def test_windows_needs_directory(tmp_path, capsys, ro):
    f = tmp_path / "x"
    f.write_text("x")
    assert main([str(f), "--windows", "--json"]) == EXIT_ERROR


def test_windows_and_files_from_is_usage_error():
    with pytest.raises(SystemExit) as e:
        main(["--files-from", "-", "--windows"])
    assert e.value.code == 2


def test_end_to_end_eicar_on_fake_volume(tmp_path, capsys, ro, monkeypatch):
    monkeypatch.delenv("CGSCAN_MB_KEY", raising=False)
    monkeypatch.setattr(cli, "load_env", lambda: None)   # never touch the real .env
    vol = _fake_volume(tmp_path)
    code = main([str(vol), "--windows", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 30
    assert out["mode"] == "offline-windows"
    assert out["summary"]["files"] == 2
    assert out["summary"]["skipped"] == 4
    hit = out["results"][0]
    assert hit["win_path"] == r"C:\Users\bob\Downloads\invoice.com"
    assert hit["verdict"] == "Malware"


class _Allow(Check):
    name = "allowlist"
    def run(self, path):
        return [Property("allowlist:nsrl", Verdict.CLEAN)]


class _Net(Check):
    name = "net"
    network = True
    calls = 0
    def run(self, path):
        _Net.calls += 1
        return []


class _Local(Check):
    name = "local"
    def run(self, path):
        return [Property("yara:x", Verdict.MALWARE)]


def test_allowlisted_files_skip_network_but_not_local_checks(tmp_path):
    f = tmp_path / "a"
    f.write_text("a")
    _Net.calls = 0
    r = scan_files([f], [_Allow(), _Net(), _Local()], skip_network_if_allowlisted=True)
    assert _Net.calls == 0
    assert r[0].verdict == Verdict.MALWARE      # allowlist still never hides malware
    scan_files([f], [_Allow(), _Net()])          # default: network check runs
    assert _Net.calls == 1
