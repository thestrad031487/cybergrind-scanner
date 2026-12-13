"""Offline Windows volume support.

Scanning a Windows drive from Linux (a boot USB, or a disk image on a loop
device) looks like scanning any directory, with a few differences:

* The volume must be mounted read-only. We're looking at a possibly infected
  machine: nothing on it should change until we decide to quarantine, and
  that's an explicit, separate step.
* Some files are huge and never worth scanning (pagefile.sys, hiberfil.sys,
  swapfile.sys) and some folders are OS bookkeeping (System Volume
  Information). Skip them but count them.
* NTFS junctions and symlinks show up as symlinks under ntfs-3g/ntfs3.
  Following them double-scans folders (Documents and Settings -> Users) or
  walks off the volume entirely, so the walk never follows links.
* Paths in reports should read the way a Windows user knows them
  (C:\\Users\\...), not /mnt/win/Users/...
"""
from __future__ import annotations
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

# Root-level files that are memory/swap images, not things malware lives in.
SKIP_ROOT_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"}
# Folder names skipped anywhere in the tree. Compared case-insensitively.
SKIP_DIRS = {"system volume information"}

# Hard cap for --windows walks. Files between the big-file threshold
# (bigfile.BIG_FILE_MB) and this are scanned in bounded pieces; only files
# over it are skipped, and those are counted as too_large.
DEFAULT_MAX_MB = 4096


@dataclass
class WalkResult:
    files: list[Path] = field(default_factory=list)
    skipped: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str, n: int = 1) -> None:
        self.skipped += n
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + n


def is_readonly_mount(path: Path) -> bool:
    """True if the filesystem holding `path` is mounted read-only."""
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def walk_windows_volume(root: Path, max_bytes: int = 0) -> WalkResult:
    """Every regular file under root, minus the skip lists, without following
    links. max_bytes=0 means no size limit."""
    out = WalkResult()

    def _onerror(e: OSError) -> None:
        out.skip("unreadable")

    for dirpath, dirnames, filenames in os.walk(root, onerror=_onerror, followlinks=False):
        d = Path(dirpath)
        keep = []
        for name in dirnames:
            if name.lower() in SKIP_DIRS:
                out.skip("system_dir")
            elif (d / name).is_symlink():
                out.skip("link")
            else:
                keep.append(name)
        dirnames[:] = keep

        at_root = d == root
        for name in filenames:
            p = d / name
            if at_root and name.lower() in SKIP_ROOT_FILES:
                out.skip("system_file")
                continue
            try:
                st = p.lstat()
            except OSError:
                out.skip("unreadable")
                continue
            if p.is_symlink():
                out.skip("link")
                continue
            if not p.is_file():
                out.skip("special")
                continue
            if max_bytes and st.st_size > max_bytes:
                out.skip("too_large")
                continue
            out.files.append(p)
    return out


def to_windows_path(root: Path, p: Path, drive: str = "C:") -> str:
    """/mnt/win/Users/bob/x.exe -> C:\\Users\\bob\\x.exe"""
    rel = Path(p).relative_to(root)
    return str(PureWindowsPath(drive + "\\", *rel.parts))


# --- volume state -------------------------------------------------------------
#
# Writing to a volume Windows didn't close cleanly is how you lose data:
# its journal ($LogFile) may hold changes that were never applied. ntfs3
# refuses a read-write mount of a dirty volume, but ntfs-3g "fixes" it (resets
# the journal) and mounts anyway, and both are silent on read-only mounts.
# So before anything writes (quarantine remove, remediate), check.

NTFS_VOLUME_DIRTY = 0x0001
NTFS_FSTYPES = {"ntfs3", "ntfs", "fuseblk"}  # fuseblk: ntfs-3g
_VOLUME_INFORMATION = 0x70


class VolumeError(Exception):
    pass


def _unescape_mountinfo(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def mount_for(path: Path, mountinfo: str | None = None) -> dict | None:
    """The mountinfo entry holding path: {mountpoint, fstype, source, options}."""
    if mountinfo is None:
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text()
        except OSError:
            return None
    target = os.path.realpath(path)
    best = None
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        f, r = left.split(), right.split()
        if len(f) < 6 or len(r) < 3:
            continue
        mp = _unescape_mountinfo(f[4])
        if target == mp or target.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) > len(best["mountpoint"]):
                best = {"mountpoint": mp, "fstype": r[0], "source": _unescape_mountinfo(r[1]),
                        "options": set(f[5].split(",")) | set(r[2].split(","))}
    return best


def read_ntfs_dirty(device: str | Path) -> bool:
    """The dirty bit from $Volume's $VOLUME_INFORMATION, read straight off
    the device or image. Raises VolumeError if it isn't readable NTFS."""
    with open(device, "rb") as f:
        boot = f.read(512)
        if boot[3:11] != b"NTFS    ":
            raise VolumeError("not an NTFS boot sector")
        bps = struct.unpack_from("<H", boot, 0x0B)[0]
        spc = boot[0x0D]
        spc = 1 << (256 - spc) if spc > 0x80 else spc
        cluster = bps * spc
        mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
        cpr = struct.unpack_from("<b", boot, 0x40)[0]
        rec_size = 1 << -cpr if cpr < 0 else cpr * cluster
        if not (512 <= rec_size <= 65536 and cluster and bps):
            raise VolumeError("implausible NTFS geometry")
        # $Volume is MFT record 3; the first records are always contiguous.
        f.seek(mft_lcn * cluster + 3 * rec_size)
        rec = bytearray(f.read(rec_size))
    if rec[:4] != b"FILE":
        raise VolumeError("$Volume MFT record not found")
    usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
    usn = rec[usa_off:usa_off + 2]
    for i in range(1, usa_cnt):
        end = i * 512 - 2
        if end + 2 > len(rec) or rec[end:end + 2] != usn:
            raise VolumeError("MFT record fixup mismatch (torn write?)")
        rec[end:end + 2] = rec[usa_off + 2 * i:usa_off + 2 * i + 2]
    off = struct.unpack_from("<H", rec, 0x14)[0]
    while off + 8 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, off)
        if atype == 0xFFFFFFFF or alen == 0:
            break
        if atype == _VOLUME_INFORMATION and rec[off + 8] == 0:  # resident
            coff = struct.unpack_from("<H", rec, off + 0x14)[0]
            flags = struct.unpack_from("<H", rec, off + coff + 0x0A)[0]
            return bool(flags & NTFS_VOLUME_DIRTY)
        off += alen
    raise VolumeError("$VOLUME_INFORMATION not found")


def volume_state(path: Path, mountinfo: str | None = None) -> dict:
    """{fstype, source, rw, dirty: True/False/None, how}. dirty=None means
    it couldn't be determined (e.g. no access to the device)."""
    m = mount_for(path, mountinfo)
    st = {"fstype": m["fstype"] if m else None, "source": m["source"] if m else None,
          "rw": bool(m and "rw" in m["options"]), "dirty": None, "how": "unknown"}
    if m is None:
        return st
    if m["fstype"] not in NTFS_FSTYPES:
        st["how"] = "not-ntfs"
        return st
    # ntfs3 won't mount a dirty volume read-write without force, so a rw
    # ntfs3 mount without force is clean. (Not true for ntfs-3g.)
    if m["fstype"] == "ntfs3" and st["rw"] and "force" not in m["options"]:
        st.update(dirty=False, how="ntfs3-rw-mount")
        return st
    src = m["source"]
    if src.startswith("/dev/") or os.path.isfile(src):
        try:
            st.update(dirty=read_ntfs_dirty(src), how="ntfs-volume-flags")
        except (OSError, VolumeError) as e:
            st["how"] = f"unknown ({e.__class__.__name__}: {e})"
    return st


def require_clean_volume(path: Path, skip_check: bool = False) -> dict:
    """Refuse to write to a dirty NTFS volume; refuse an unknown one unless
    skip_check. Returns the state."""
    st = volume_state(path)
    if st["how"] == "not-ntfs":
        return st
    if st["dirty"]:
        raise VolumeError("the NTFS volume is marked dirty (Windows didn't close it cleanly). "
                          "Boot Windows and run `chkdsk C: /f` (or restart once so autochk runs), "
                          "shut down fully, then try again. Don't force-mount it read-write.")
    if st["dirty"] is None and not skip_check:
        raise VolumeError(f"can't tell whether the volume is clean ({st['how']}; fs {st['fstype']}, "
                          f"source {st['source']}). Run as root so the device can be read, mount "
                          "with ntfs3, or pass --skip-volume-check if you've checked it yourself")
    return st
