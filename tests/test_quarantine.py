"""Quarantine: archive, verify, remove, restore. No real checks or network:
ScanResults are built by hand."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path

import pytest

pyzipper = pytest.importorskip("pyzipper")

from cgscan import quarantine as qt
from cgscan.core import Property, ScanResult, Verdict

PW = b"correct horse battery"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def flagged(path: Path, weight=Verdict.MALWARE, name="yara:EICAR") -> ScanResult:
    r = ScanResult(path=path)
    r.add(Property(name, weight, "test"))
    return r


@pytest.fixture
def vol(tmp_path):
    """A fake Windows volume with one dropper and one shell-history hit."""
    root = tmp_path / "win"
    dl = root / "Users" / "logan" / "Downloads"
    dl.mkdir(parents=True)
    (dl / "invoice.pdf.exe").write_bytes(EICAR)
    hist = root / "Users/logan/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
    hist.mkdir(parents=True)
    (hist / "ConsoleHost_history.txt").write_bytes(b"echo " + EICAR)
    return root


def test_protected_paths(vol):
    assert qt.protected_reason(vol / "Windows/System32/config/SOFTWARE", vol) == "registry_hive"
    assert qt.protected_reason(vol / "Users/logan/NTUSER.DAT", vol) == "registry_hive"
    assert qt.protected_reason(vol / "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db", vol) == "search_index"
    assert qt.protected_reason(vol / "Windows/System32/drivers/x.sys", vol) == "os_dir"
    assert qt.protected_reason(vol / "Users/logan/Downloads/invoice.pdf.exe", vol) is None
    assert qt.protected_reason(vol / "ProgramData/SysCache/svchost.exe", vol) is None
    assert qt.protected_reason(Path("/home/x/.bash_history")) == "shell_history"
    assert qt.protected_reason(Path("/etc/passwd")) == "system_path"
    assert qt.protected_reason(Path("/tmp/evil.bin")) is None


def test_select_threshold_and_protection(vol):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    hist = next(vol.rglob("ConsoleHost_history.txt"))
    sus = flagged(vol / "Users/logan/Downloads/maybe.exe", Verdict.SUSPICIOUS)
    take, skipped = qt.select([flagged(exe), flagged(hist), sus], Verdict.MALWARE, vol)
    assert [r.path for r in take] == [exe]
    assert skipped == [{"path": str(hist), "verdict": "Malware", "reason": "shell_history"}]
    take, _ = qt.select([flagged(exe), sus], Verdict.SUSPICIOUS, vol)
    assert len(take) == 2


def test_quarantine_archive_is_encrypted_and_verified(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    qdir = tmp_path / "q"
    rep = qt.quarantine([flagged(exe)], PW, qdir, mode="offline-windows", win_root=vol)
    assert not rep.failed and len(rep.quarantined) == 1
    item = rep.quarantined[0]
    assert item["win_path"] == "C:\\Users\\logan\\Downloads\\invoice.pdf.exe"
    assert item["sha256"] == hashlib.sha256(EICAR).hexdigest()
    assert exe.exists(), "quarantine must never delete"

    archive = Path(rep.archive)
    assert oct(archive.stat().st_mode & 0o777) == "0o600"
    raw = archive.read_bytes()
    assert EICAR not in raw and b"invoice" not in raw, "content and names must be encrypted"

    with qt.open_archive(archive, PW) as (z, manifest):
        assert manifest["format"] == qt.FORMAT
        assert manifest["items"][0]["rel_path"] == "Users/logan/Downloads/invoice.pdf.exe"
        assert z.read("files/0001.bin") == EICAR
    with pytest.raises(qt.QuarantineError, match="wrong password"):
        with qt.open_archive(archive, b"nope"):
            pass


def test_quarantine_nothing_selected_makes_no_archive(vol, tmp_path):
    hist = next(vol.rglob("ConsoleHost_history.txt"))
    rep = qt.quarantine([flagged(hist)], PW, tmp_path / "q", win_root=vol)
    assert rep.archive is None and len(rep.not_actioned) == 1
    assert not (tmp_path / "q").exists()


def test_quarantine_refuses_symlink_swap(tmp_path):
    target = tmp_path / "secret"
    target.write_bytes(b"not malware")
    link = tmp_path / "evil.exe"
    link.symlink_to(target)
    rep = qt.quarantine([flagged(link)], PW, tmp_path / "q")
    assert rep.failed and not rep.quarantined


def test_dest_inside_target_refused(vol):
    with pytest.raises(qt.QuarantineError, match="inside the scan target"):
        qt.check_dest(vol / "cgq", vol)
    qt.check_dest(vol.parent / "elsewhere", vol)


def test_remove_checks_then_deletes(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    rep = qt.quarantine([flagged(exe)], PW, tmp_path / "q", mode="offline-windows", win_root=vol)
    archive = Path(rep.archive)

    plan = qt.plan_remove(archive, PW)
    assert [p.problem for p in plan] == [None]
    done = qt.do_remove(archive, plan)
    assert done == [{"id": "0001", "path": str(exe)}]
    assert not exe.exists()
    assert qt.item_status(archive) == {"0001": "removed"}
    assert [p.problem for p in qt.plan_remove(archive, PW)] == ["already removed"]


def test_remove_refuses_changed_file(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    exe.write_bytes(b"something else now")
    assert qt.plan_remove(archive, PW)[0].problem == "original changed since quarantine"


def test_remove_remaps_root(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    moved = tmp_path / "mnt-later"
    vol.rename(moved)
    plan = qt.plan_remove(archive, PW, root=moved)
    assert plan[0].path == moved / "Users/logan/Downloads/invoice.pdf.exe"
    assert plan[0].problem is None


def test_remove_refuses_junction_escape(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    # Replace Downloads with a link pointing off the volume, holding an
    # identical file. The hash matches, the location doesn't.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "invoice.pdf.exe").write_bytes(EICAR)
    exe.unlink()
    exe.parent.rmdir()
    exe.parent.symlink_to(outside)
    assert qt.plan_remove(archive, PW)[0].problem == "path resolves outside the volume"


def test_restore_to_dir_and_original(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    os.chmod(exe, 0o640)
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)

    restored, failed = qt.restore(archive, PW, to=tmp_path / "out")
    assert not failed
    out = tmp_path / "out" / "0001" / "invoice.pdf.exe"
    assert out.read_bytes() == EICAR and (out.stat().st_mode & 0o777) == 0o640
    assert qt.item_status(archive) == {}, "a --to copy must not change the item's status"

    # Original still there: restoring in place needs --force.
    _, failed = qt.restore(archive, PW)
    assert "destination exists" in failed[0]["error"]

    qt.do_remove(archive, qt.plan_remove(archive, PW))
    restored, failed = qt.restore(archive, PW)
    assert not failed and exe.read_bytes() == EICAR
    assert qt.item_status(archive) == {"0001": "restored"}
    assert not list(exe.parent.glob(".*.tmp"))


def test_pick_unknown_id(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    with pytest.raises(qt.QuarantineError, match="no such item"):
        qt.plan_remove(archive, PW, ids=["7"])
    assert qt.plan_remove(archive, PW, ids=["1"])[0].item["id"] == "0001"


def test_password_from_env(monkeypatch):
    monkeypatch.setenv(qt.PASS_ENV, "x" * 12)
    assert qt.get_password(confirm=True) == b"x" * 12
    monkeypatch.setenv(qt.PASS_ENV, "short")
    with pytest.raises(qt.QuarantineError, match="at least"):
        qt.get_password(confirm=True)
    assert qt.get_password(confirm=False) == b"short"  # opening old archives still works


def test_log_has_no_content(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    log = qt.log_path(archive).read_text()
    assert EICAR.decode() not in log
    assert json.loads(log.splitlines()[0])["action"] == "created"


def test_confirm_on_tty_with_real_pty():
    # A pty isn't seekable, like the terminal that broke text-mode 'r+'.
    import pty
    master, slave = pty.openpty()
    try:
        os.write(master, b"delete\n")
        assert qt.confirm_on_tty("Delete? ", tty=os.ttyname(slave)) == "delete"
    finally:
        os.close(master)
        os.close(slave)


def test_confirm_on_tty_missing_terminal(tmp_path):
    assert qt.confirm_on_tty("x? ", tty=str(tmp_path / "nope")) is None


def test_password_prompt_retries(monkeypatch):
    monkeypatch.delenv(qt.PASS_ENV, raising=False)
    answers = iter(["short", "long-enough-pass", "long-enough-pass"])
    monkeypatch.setattr(qt.getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr("builtins.open", _fake_tty_open(open))
    assert qt.get_password(confirm=True) == b"long-enough-pass"


def _fake_tty_open(real_open):
    def fake(path, *a, **k):
        if path == "/dev/tty":
            import io
            return io.StringIO()
        return real_open(path, *a, **k)
    return fake


def test_restore_refuses_junction_escape(vol, tmp_path):
    exe = vol / "Users/logan/Downloads/invoice.pdf.exe"
    archive = Path(qt.quarantine([flagged(exe)], PW, tmp_path / "q", win_root=vol).archive)
    outside = tmp_path / "outside"
    outside.mkdir()
    exe.unlink()
    exe.parent.rmdir()
    exe.parent.symlink_to(outside)
    restored, failed = qt.restore(archive, PW)
    assert not restored and "outside the volume" in failed[0]["error"]
    assert not (outside / "invoice.pdf.exe").exists()
