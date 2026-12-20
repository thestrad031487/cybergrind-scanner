"""volumes mount / unmount. The mount and umount programs are replaced by a
stand-in, so these tests need neither root nor ntfs3 and mount nothing."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from cgscan import mounts as mt
from cgscan import volumes as vm

READY = {"type": "ntfs", "label": "", "windows": True, "dirty": False, "dirty_why": [],
         "hibernated": False, "problems": []}
ROOT = "29 1 8:2 / / rw shared:1 - ext4 /dev/sda2 rw\n"


class Fake:
    """Pretends to be the kernel: keeps a mountinfo table."""

    def __init__(self, monkeypatch):
        self.info, self.calls, self.state = ROOT, [], dict(READY)
        self.fail, self.comes_up = "", None
        monkeypatch.setattr(mt, "_run", self.run)
        monkeypatch.setattr(mt, "_mountinfo", lambda: self.info)
        monkeypatch.setattr(mt, "devno", lambda d: "8:3")
        monkeypatch.setattr(mt.vm, "inspect", lambda d: self.state)
        monkeypatch.setattr(mt, "volume_state", lambda at: self.seen())
        monkeypatch.setattr(mt, "is_readonly_mount", lambda at: not self.seen()["rw"])
        monkeypatch.setattr(mt.os, "geteuid", lambda: 0)
        monkeypatch.setenv("SUDO_UID", "1000")
        monkeypatch.setenv("SUDO_GID", "1001")

    def seen(self):
        e = mt._entries(self.info)[-1]
        return {"fstype": e["fstype"], "rw": e["rw"], "dirty": False if e["rw"] else None}

    def run(self, argv):
        self.calls.append(argv)
        if self.fail:
            return subprocess.CompletedProcess(argv, 32, "", self.fail)
        if argv[0] == "mount":
            fstype, mode = self.comes_up or ("ntfs3", argv[5].split(",")[0])
            self.info += f"50 29 8:3 / {argv[-1]} {mode} shared:9 - {fstype} {argv[-2]} {mode}\n"
        else:
            lines = self.info.splitlines(True)
            i = max(i for i, l in enumerate(lines) if l.split()[4] == argv[-1])
            self.info = "".join(lines[:i] + lines[i + 1:])
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def k(monkeypatch):
    return Fake(monkeypatch)


def test_read_only_by_default(k, tmp_path, capsys):
    at = tmp_path / "win"
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(at)]) == 0
    assert k.calls == [["mount", "-i", "-t", "ntfs3", "-o",
                        "ro,nosuid,nodev,noexec,uid=1000,gid=1001,umask=077", "--", "/dev/sda3", str(at)]]
    out = capsys.readouterr().out
    assert "read-only" in out and "--allow-rw" not in out
    assert vm.cli_main(["unmount", str(at)]) == 0
    assert k.info == ROOT


@pytest.mark.parametrize("change", [
    {"dirty": True, "dirty_why": ["journal still open"]}, {"hibernated": True},
    {"dirty": None}, {"hibernated": None}, {"windows": None}, {"windows": False}])
def test_rw_only_when_ready(k, tmp_path, capsys, change):
    k.state.update(change)
    assert vm.cli_main(["mount", "/dev/sda3", "--rw", "--at", str(tmp_path / "w")]) == 2
    assert not k.calls and "won't mount /dev/sda3 read-write" in capsys.readouterr().err
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w")]) == 0, "read-only is fine"


def test_rw_when_ready(k, tmp_path, capsys):
    assert vm.cli_main(["mount", "/dev/sda3", "--rw", "--at", str(tmp_path / "w")]) == 0
    assert k.calls[0][5].startswith("rw,") and "force" not in k.calls[0][5]
    assert "READ-WRITE" in capsys.readouterr().out


@pytest.mark.parametrize("comes_up", [("ntfs3", "ro"), ("fuseblk", "rw")])
def test_wrong_result_is_undone(k, tmp_path, capsys, comes_up):
    k.comes_up = comes_up
    assert vm.cli_main(["mount", "/dev/sda3", "--rw", "--at", str(tmp_path / "w")]) == 2
    assert k.calls[-1][0] == "umount" and k.info == ROOT
    assert "undone" in capsys.readouterr().err


def test_a_read_only_request_never_stays_writable(k, tmp_path):
    k.comes_up = ("ntfs3", "rw")
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w")]) == 2
    assert k.info == ROOT


def test_failures_are_reported_not_worked_around(k, tmp_path, capsys):
    k.fail = "mount: /mnt/win: unknown filesystem type 'ntfs3'.\x1b[31m"
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w")]) == 2
    err = capsys.readouterr().err
    assert len(k.calls) == 1 and "5.15" in err and "\x1b" not in err


def test_locked_and_foreign_partitions(k, tmp_path, capsys):
    k.state = {**READY, "type": "bitlocker", "windows": None}
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w")]) == 2
    k.state = None
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w")]) == 2
    err = capsys.readouterr().err
    assert "BitLocker" in err and "isn't an NTFS partition" in err and not k.calls


def test_mount_point_must_be_free(k, tmp_path, capsys):
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").touch()
    (tmp_path / "link").symlink_to(tmp_path)
    for at in (full, tmp_path / "link", full / "x"):
        assert vm.cli_main(["mount", "/dev/sda3", "--at", str(at)]) == 2
    at = tmp_path / "w"
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(at)]) == 0
    assert vm.cli_main(["mount", "/dev/sda3", "--at", str(tmp_path / "w2")]) == 2
    assert "already mounted at" in capsys.readouterr().err
    assert len(k.calls) == 1


def _v(device, **kw):
    v = {"device": device, "size": 10**9, "model": "", **READY, **kw}
    return {**v, "status": vm.assess(v)[0]}


def test_choose_never_guesses():
    data, win, win2 = _v("/dev/sda4", windows=False), _v("/dev/sda3"), _v("/dev/sdb3", dirty=True)
    assert mt.choose([data, win], [])["device"] == "/dev/sda3"
    with pytest.raises(mt.MountError, match="/dev/sda3 .*/dev/sdb3"):
        mt.choose([win, win2], [])
    for vols, msg in (([data], "no Windows partition"), ([_v("x", windows=None)], "couldn't tell"),
                      ([_v("x", type="bitlocker", windows=None)], "BitLocker")):
        with pytest.raises(mt.MountError, match=msg):
            mt.choose(vols, [])


def test_unmount_only_touches_ntfs(k, capsys):
    assert vm.cli_main(["unmount", "/"]) == 2
    assert vm.cli_main(["unmount", "/nowhere"]) == 2
    err = capsys.readouterr().err
    assert "leaving it alone" in err and "isn't mounted" in err and not k.calls


def test_unmount_reports_busy_and_leftovers(k, capsys):
    line = "50 29 8:3 / {} ro shared:9 - ntfs3 /dev/sda3 ro\n"
    k.info += line.format("/mnt/win") + line.format("/media/x")
    k.fail = "umount: /mnt/win: target is busy."
    assert vm.cli_main(["unmount"]) == 2
    assert "try again" in capsys.readouterr().err and all("-l" not in c and "-f" not in c for c in k.calls)
    k.fail = ""
    assert vm.cli_main(["unmount"]) == 2
    assert "still mounted at /media/x" in capsys.readouterr().err


def test_needs_root_and_a_block_device(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(mt, "_run", lambda a: pytest.fail("ran a command"))
    monkeypatch.setattr(mt.os, "geteuid", lambda: 1000)
    assert vm.cli_main(["mount"]) == 2 and vm.cli_main(["unmount"]) == 2
    monkeypatch.setattr(mt.os, "geteuid", lambda: 0)
    (tmp_path / "img").touch()
    assert vm.cli_main(["mount", str(tmp_path / "img"), "--at", str(tmp_path / "w")]) == 2
    err = capsys.readouterr().err
    assert "sudo" in err and "losetup" in err
