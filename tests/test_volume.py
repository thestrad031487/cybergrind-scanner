"""NTFS dirty-flag detection and the "is this volume safe to write" gate.
Real-image tests need mkntfs (ntfs-3g / ntfsprogs) and skip without it.
The dirty bit is set by hand here; the offsets were cross-checked against
`ntfsinfo -f -m` (reports 0x0001 DIRTY) and `ntfsfix -d` (clears it)."""
from __future__ import annotations
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from cgscan import offline as off


def _geometry(img: Path):
    b = img.read_bytes()[:512]
    bps = struct.unpack_from("<H", b, 0x0B)[0]
    spc = b[0x0D]
    cl = bps * (1 << (256 - spc) if spc > 0x80 else spc)
    mft, mirr = struct.unpack_from("<QQ", b, 0x30)
    cpr = struct.unpack_from("<b", b, 0x40)[0]
    rs = 1 << -cpr if cpr < 0 else cpr * cl
    return cl, mft, mirr, rs


def set_volume_flags(img: Path, flags: int) -> None:
    """Write $VOLUME_INFORMATION flags in $MFT and $MFTMirr record 3."""
    cl, mft, mirr, rs = _geometry(img)
    data = bytearray(img.read_bytes())
    base = mft * cl + 3 * rs
    off_ = struct.unpack_from("<H", data, base + 0x14)[0]
    while True:
        t, l = struct.unpack_from("<II", data, base + off_)
        if t == 0x70:
            pos = off_ + struct.unpack_from("<H", data, base + off_ + 0x14)[0] + 0x0A
            break
        off_ += l
    assert pos % 512 not in (510, 511)
    for start in (base, mirr * cl + 3 * rs):
        struct.pack_into("<H", data, start + pos, flags)
    img.write_bytes(bytes(data))


@pytest.fixture
def ntfs_img(tmp_path):
    if not shutil.which("mkntfs"):
        pytest.skip("mkntfs not installed")
    img = tmp_path / "vol.img"
    with open(img, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run(["mkntfs", "-F", "-Q", "-L", "T", str(img)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return img


def test_dirty_flag_round_trip(ntfs_img):
    assert off.read_ntfs_dirty(ntfs_img) is False
    set_volume_flags(ntfs_img, 0x0001)
    assert off.read_ntfs_dirty(ntfs_img) is True
    set_volume_flags(ntfs_img, 0x0000)
    assert off.read_ntfs_dirty(ntfs_img) is False


@pytest.mark.skipif(not shutil.which("ntfsinfo"), reason="ntfsinfo not installed")
def test_agrees_with_ntfsinfo(ntfs_img):
    set_volume_flags(ntfs_img, 0x0001)
    out = subprocess.run(["ntfsinfo", "-f", "-m", str(ntfs_img)], capture_output=True, text=True).stdout
    assert "DIRTY" in out and off.read_ntfs_dirty(ntfs_img) is True


def test_torn_record_and_garbage(ntfs_img, tmp_path):
    cl, mft, _, rs = _geometry(ntfs_img)
    data = bytearray(ntfs_img.read_bytes())
    data[mft * cl + 3 * rs + 510] ^= 0xFF      # break the first sector's fixup
    ntfs_img.write_bytes(bytes(data))
    with pytest.raises(off.VolumeError, match="fixup"):
        off.read_ntfs_dirty(ntfs_img)
    junk = tmp_path / "junk"
    junk.write_bytes(b"\x00" * 4096)
    with pytest.raises(off.VolumeError, match="boot sector"):
        off.read_ntfs_dirty(junk)


def mi(mountpoint, fstype, source, opts="rw,relatime", super_opts="rw"):
    return f"36 25 0:42 / {mountpoint} {opts} shared:1 - {fstype} {source} {super_opts}\n"


def test_mount_for_picks_longest_and_unescapes():
    info = mi("/", "ext4", "/dev/sda1") + mi("/mnt/my\\040win", "ntfs3", "/dev/loop0p3")
    m = off.mount_for(Path("/mnt/my win/Windows"), info)
    assert m["mountpoint"] == "/mnt/my win" and m["fstype"] == "ntfs3"
    assert off.mount_for(Path("/home/x"), info)["fstype"] == "ext4"


def test_volume_state_cases(ntfs_img):
    p = Path("/mnt/win")
    st = off.volume_state(p, mi("/mnt/win", "ntfs3", "/dev/loop9p3", "rw", "rw,uid=100000"))
    assert st["dirty"] is False and st["how"] == "ntfs3-rw-mount", "driver enforced it"
    st = off.volume_state(p, mi("/mnt/win", "ext4", "/dev/sdb1"))
    assert st["how"] == "not-ntfs"
    set_volume_flags(ntfs_img, 0x0001)
    # ntfs-3g (fuseblk) and ntfs3 with force: read the flag from the source.
    for fstype, so in (("fuseblk", "rw"), ("ntfs3", "rw,force")):
        st = off.volume_state(p, mi("/mnt/win", fstype, str(ntfs_img), "rw", so))
        assert st["dirty"] is True and st["how"] == "ntfs-volume-flags", fstype
    st = off.volume_state(p, mi("/mnt/win", "fuseblk", "/dev/nonexistent"))
    assert st["dirty"] is None and st["how"].startswith("unknown")


def test_require_clean_volume(monkeypatch):
    states = {"dirty": {"dirty": True, "how": "ntfs-volume-flags", "fstype": "fuseblk", "source": "x"},
              "unknown": {"dirty": None, "how": "unknown", "fstype": "fuseblk", "source": "x"},
              "clean": {"dirty": False, "how": "ntfs3-rw-mount", "fstype": "ntfs3", "source": "x"},
              "ext4": {"dirty": None, "how": "not-ntfs", "fstype": "ext4", "source": "x"}}
    for name, st in states.items():
        monkeypatch.setattr(off, "volume_state", lambda p, s=st: dict(s))
        if name == "dirty":
            with pytest.raises(off.VolumeError, match="chkdsk"):
                off.require_clean_volume(Path("/x"), skip_check=True)
        elif name == "unknown":
            with pytest.raises(off.VolumeError, match="skip-volume-check"):
                off.require_clean_volume(Path("/x"))
            off.require_clean_volume(Path("/x"), skip_check=True)
        else:
            off.require_clean_volume(Path("/x"))


def test_remediate_refuses_dirty(monkeypatch, tmp_path):
    from cgscan import remediate as rm
    monkeypatch.setattr(off, "volume_state",
                        lambda p: {"dirty": True, "how": "ntfs-volume-flags", "fstype": "fuseblk", "source": "x"})
    with pytest.raises(rm.RemediationError, match="dirty"):
        rm.check_volume(tmp_path, skip_volume_check=True)
