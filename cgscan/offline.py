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
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

# Root-level files that are memory/swap images, not things malware lives in.
SKIP_ROOT_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"}
# Folder names skipped anywhere in the tree. Compared case-insensitively.
SKIP_DIRS = {"system volume information"}

DEFAULT_MAX_MB = 200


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
