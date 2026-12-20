"""`cgscan.cli volumes`: find the Windows partition on this machine.

For a PC booted from a Linux USB. Lists NTFS and BitLocker partitions, which
one holds Windows, and whether it can be cleaned now or only scanned (dirty or
hibernated). Nothing is mounted or written here: partitions are opened
read-only and read with cgscan.ntfs. `volumes mount` and `volumes unmount` are
in cgscan.mounts.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import shlex
import sys
from pathlib import Path

from cgscan.ntfs import NtfsReader, VolumeError
from cgscan.offline import _unescape_mountinfo, volume_state
from cgscan.remediate import HIBERNATED_MAGIC

SYS_BLOCK = Path("/sys/class/block")
# Never hold a Windows partition, or can hang on open with no medium in them.
SKIP_DEVICES = ("ram", "zram", "sr", "fd", "mtd", "nbd")


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace").strip()
    except OSError:
        return ""


def block_devices(sys_block: Path = SYS_BLOCK) -> list[dict]:
    """Partitions, plus disks and mapper devices without partitions."""
    out = []
    for d in sorted(sys_block.iterdir(), key=lambda p: p.name):
        if d.name.startswith(SKIP_DEVICES) or not _read(d / "size").isdigit():
            continue
        size = int(_read(d / "size")) * 512
        is_part = (d / "partition").exists()
        real = Path(os.path.realpath(d))
        if not size or (not is_part and any((c / "partition").exists() for c in real.iterdir()
                                            if c.is_dir())):
            continue
        disk = real.parent if is_part else real
        dm = _read(d / "dm/name")
        out.append({"device": f"/dev/mapper/{dm}" if dm else "/dev/" + d.name.replace("!", "/"),
                    "size": size, "model": _read(disk / "device/model"),
                    "removable": _read(disk / "removable") == "1", "devno": _read(d / "dev")})
    return out


def mountpoints(mountinfo: str) -> dict[str, list[str]]:
    """major:minor -> where it's mounted. Device numbers, not names, because
    the same device can be mounted under several names."""
    out: dict[str, list[str]] = {}
    for line in mountinfo.splitlines():
        f = line.split()
        if len(f) > 4:
            out.setdefault(f[2], []).append(_unescape_mountinfo(f[4]))
    return out


def inspect(device: str | Path) -> dict | None:
    """What's on one partition, or None if it's neither NTFS nor BitLocker.
    Raises OSError if it can't be read. Fields that couldn't be worked out are
    None, with the reason in `problems`."""
    with open(device, "rb") as f:
        magic = f.read(11)[3:]
    if magic == b"-FVE-FS-":
        return {"type": "bitlocker", "label": "", "windows": None, "dirty": None,
                "dirty_why": [], "hibernated": None, "problems": []}
    if magic != b"NTFS    ":
        return None
    v = {"type": "ntfs", "label": "", "windows": None, "dirty": None, "dirty_why": [],
         "hibernated": None, "problems": []}

    def ask(key, fn):
        try:
            v[key] = fn()
        except (VolumeError, OSError) as e:
            v["problems"].append(f"{key}: {e}")

    try:
        reader = NtfsReader(device)
    except VolumeError as e:
        v["problems"].append(str(e))
        return v
    with reader as r:
        ask("label", r.label)

        def dirty():
            v["dirty_why"] = r.dirty_reasons()
            return bool(v["dirty_why"])
        ask("dirty", dirty)
        ask("windows", lambda: r.find("Windows", "System32", "config", "SOFTWARE") is not None)

        def hib():
            ref = r.find("hiberfil.sys")
            return ref is not None and r.head(ref, 4) in HIBERNATED_MAGIC
        ask("hibernated", hib)
    return v


def assess(v: dict) -> tuple[str, str]:
    """(status, what it means). Status: ready, scan-only, data, locked, unknown."""
    if v["type"] == "bitlocker":
        return "locked", "BitLocker: unlock it first (needs the recovery key or password)"
    if v["windows"] is None:
        return "unknown", "couldn't tell whether this holds Windows"
    if not v["windows"]:
        return "data", "no Windows install"
    if v["hibernated"]:
        return "scan-only", ("hibernated (Fast Startup or sleep): scan it, but before cleaning "
                             "boot Windows and run `shutdown /s /t 0`")
    if v["dirty"]:
        why = f" ({', '.join(v['dirty_why'])})" if v["dirty_why"] else ""
        return "scan-only", (f"not closed cleanly{why}: scan it, but before cleaning boot Windows, "
                             "restart once so it checks the disk, then run `shutdown /s /t 0`")
    if v["dirty"] is None or v["hibernated"] is None:
        return "scan-only", "couldn't confirm it's safe to write to, so scan only"
    return "ready", "clean shutdown: can be scanned and cleaned"


def survey(devices: list[dict], mountinfo: str = "") -> tuple[list[dict], list[dict]]:
    """(volumes, unreadable devices)"""
    mounts = mountpoints(mountinfo)
    vols, unreadable = [], []
    for d in devices:
        try:
            v = inspect(d["device"])
        except OSError as e:
            if e.errno != errno.ENOMEDIUM:
                unreadable.append({"device": d["device"], "error": e.strerror or str(e),
                                   "permission": isinstance(e, PermissionError)})
            continue
        if v is None:
            continue
        v = {"device": d["device"], "size": d["size"], "model": d["model"],
             "removable": d["removable"], "mounted": mounts.get(d["devno"], []), **v}
        if v["mounted"] and v["type"] == "ntfs":
            # The driver sets the flag on disk while a volume is mounted
            # read-write, so for mounted volumes ask the way the write gate does.
            try:
                st = volume_state(Path(v["mounted"][0]), mountinfo)
                if st["dirty"] is not None:
                    v["dirty"] = st["dirty"]
                    if not st["dirty"]:
                        v["dirty_why"] = []
            except OSError:
                pass
        v["status"], v["detail"] = assess(v)
        vols.append(v)
    order = ["ready", "scan-only", "locked", "unknown", "data"]
    return sorted(vols, key=lambda v: order.index(v["status"])), unreadable


def _clean(s: str) -> str:
    """Labels come from the disk: no control characters or escape codes."""
    return "".join(c if c.isprintable() else "?" for c in s)


def _size(n: int) -> str:
    for unit, div in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} bytes"


def print_text(vols: list[dict], unreadable: list[dict]) -> None:
    for v in vols:
        about = [_size(v["size"]), {"ntfs": "NTFS", "bitlocker": "BitLocker"}[v["type"]]]
        if v["label"]:
            about.append(f'"{_clean(v["label"])}"')
        if v["model"]:
            about.append(_clean(v["model"]))
        if v["removable"]:
            about.append("removable")
        name = "Windows" if v["windows"] else v["status"]
        print(f"[{name}] {_clean(v['device'])}  ({', '.join(about)})")
        print(f"    {v['detail']}")
        for p in v["problems"]:
            print(f"    note: {_clean(p)}")
        if v["mounted"]:
            print(f"    mounted at {_clean(', '.join(v['mounted']))}")
        elif v["windows"]:
            print(f"    to scan:  sudo {shlex.quote(sys.executable)} -m cgscan.cli "
                  f"volumes mount {shlex.quote(v['device'])}")
    if not vols:
        print("No NTFS or BitLocker partitions found.")
    for u in unreadable:
        print(f"warning: couldn't read {_clean(u['device'])}: {u['error']}", file=sys.stderr)
    if os.geteuid() != 0 and any(u["permission"] for u in unreadable):
        print("Run this with sudo so partitions can be read.", file=sys.stderr)


def cli_main(argv: list[str]) -> int:
    if argv and argv[0] in ("mount", "unmount"):
        from cgscan import mounts
        return mounts.cli_main(argv)
    ap = argparse.ArgumentParser(
        prog="cgscan volumes",
        description="List NTFS and BitLocker partitions, which one holds Windows, and whether it "
                    "was shut down cleanly. Read-only: nothing is mounted or changed. Needs root "
                    "to read partitions. Exit codes: 0 all read, 2 something couldn't be read. "
                    "See also `volumes mount --help` and `volumes unmount --help`.")
    ap.add_argument("device", nargs="*",
                    help="only look at these partitions or partition images (default: all)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    args = ap.parse_args(argv)
    try:
        known = block_devices()
    except OSError as e:
        known = []
        if not args.device:
            print(f"error: can't list block devices: {e}", file=sys.stderr)
            return 2
    if args.device:
        by_path = {os.path.realpath(d["device"]): d for d in known}
        devices = []
        for name in args.device:
            d = by_path.get(os.path.realpath(name))
            if d is None:
                try:
                    size = os.path.getsize(name)
                except OSError:
                    size = 0
                d = {"size": size, "model": "", "removable": False, "devno": ""}
            devices.append({**d, "device": name})
    else:
        devices = known
    try:
        mountinfo = Path("/proc/self/mountinfo").read_text()
    except OSError:
        mountinfo = ""
    vols, unreadable = survey(devices, mountinfo)
    if args.json:
        print(json.dumps({"scanner": "cybergrind-scanner", "mode": "volumes",
                          "volumes": vols, "unreadable": unreadable}, indent=2))
    else:
        print_text(vols, unreadable)
    return 2 if unreadable else 0
