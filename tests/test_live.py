"""Cheap checks on live/. Building and booting the image is a manual test."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

LIVE = Path(__file__).resolve().parent.parent / "live"
SCRIPTS = [LIVE / "build.sh", LIVE / "make-stick.sh",
           *(LIVE / "rootfs/usr/local/bin").iterdir(), *(LIVE / "rootfs/usr/local/sbin").iterdir(),
           *(p for p in (LIVE / "rootfs/etc/initramfs-tools").rglob("*") if p.is_file())]


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_shell_syntax(script):
    subprocess.run(["bash", "-n", str(script)], check=True)


def _packages() -> list[str]:
    lines = (LIVE / "build.sh").read_text().replace("\\\n", " ").splitlines()
    return next(line for line in lines if line.startswith("add systemd-sysv")).split()[1:]


def test_nothing_that_touches_disks_by_itself():
    assert not set(_packages()) & {"ntfs-3g", "lvm2", "mdadm", "udisks2", "live-boot", "dmraid"}


def test_dmsetup_is_included():
    """cryptsetup waits forever for a udev event without dmsetup's rules."""
    assert {"cryptsetup-bin", "dmsetup"} <= set(_packages())
