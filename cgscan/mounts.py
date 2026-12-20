"""`cgscan.cli volumes mount` and `volumes unmount`.

Mounts the Windows partition found by cgscan.volumes: read-only unless asked,
and read-write only when the partition reads as closed cleanly and not
hibernated at that moment. Always the kernel's ntfs3 driver. ntfs-3g is never
used, because it resets an open journal as it mounts and that destroys the
evidence that the volume wasn't closed cleanly. Nothing is ever forced.
"""
from __future__ import annotations

import argparse
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

from cgscan import volumes as vm
from cgscan.offline import NTFS_FSTYPES, _unescape_mountinfo, is_readonly_mount, volume_state

DEFAULT_AT = Path("/mnt/win")


class MountError(Exception):
    pass


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, errors="replace",
                          stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})


def _mountinfo() -> str:
    return Path("/proc/self/mountinfo").read_text()


def _entries(mountinfo: str) -> list[dict]:
    out = []
    for line in mountinfo.splitlines():
        left, _, right = line.partition(" - ")
        f, r = left.split(), right.split()
        if len(f) >= 6 and len(r) >= 2:
            out.append({"devno": f[2], "path": _unescape_mountinfo(f[4]), "fstype": r[0],
                        "source": _unescape_mountinfo(r[1]), "rw": "rw" in f[5].split(",")})
    return out


def devno(device: str) -> str:
    """major:minor of a block device."""
    try:
        st = os.stat(device)
    except OSError as e:
        raise MountError(f"{device}: {e.strerror}")
    if not stat.S_ISBLK(st.st_mode):
        raise MountError(f"{device} isn't a block device. For a disk image, attach it first: "
                         "losetup -r -P -f --show IMAGE")
    return f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"


def choose(vols: list[dict], unreadable: list[dict]) -> dict:
    """The one Windows partition on this machine; refuses to guess."""
    win = [v for v in vols if v["windows"]]
    if len(win) == 1:
        return win[0]
    if win:
        raise MountError("more than one Windows partition, so name the one you want: "
                         + ", ".join(f"{v['device']} ({vm._size(v['size'])}"
                                     + (f", {vm._clean(v['model'])}" if v["model"] else "") + ")"
                                     for v in win))
    if any(v["status"] == "locked" for v in vols):
        raise MountError("no readable Windows partition, but there's a BitLocker one. Unlock it "
                         "first, then name the unlocked device")
    if any(v["status"] == "unknown" for v in vols):
        raise MountError("couldn't tell which partition holds Windows; run `volumes` to see why")
    raise MountError("no Windows partition found"
                     + (f" ({len(unreadable)} device(s) couldn't be read)" if unreadable else ""))


def prepare_mountpoint(at: Path, mountinfo: str) -> Path:
    """An existing empty folder, or a new one. Never something in use."""
    if at.is_symlink():
        raise MountError(f"{at} is a symlink")
    at = Path(os.path.realpath(at))
    if any(e["path"] == str(at) for e in _entries(mountinfo)):
        raise MountError(f"something is already mounted at {at}; unmount it first")
    try:
        at.mkdir(parents=True, exist_ok=True)
        if any(at.iterdir()):
            raise MountError(f"{at} isn't empty")
    except OSError as e:
        raise MountError(f"can't use {at} as a mount point: {e.strerror}")
    return at


def owner() -> tuple[int, int]:
    """Who the files should belong to: whoever ran sudo, else us."""
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if uid.isdigit() and gid.isdigit():
        return int(uid), int(gid)
    return os.getuid(), os.getgid()


def mount(device: str, at: Path, rw: bool = False) -> dict:
    """Mount one NTFS partition and check the result. Returns its inspect() state."""
    no = devno(device)
    info = _mountinfo()
    used = [e["path"] for e in _entries(info) if e["devno"] == no]
    if used:
        raise MountError(f"{device} is already mounted at {', '.join(used)}; unmount it first")
    at = prepare_mountpoint(at, info)

    # Looked at now, not taken from an earlier listing: it may have changed.
    try:
        v = vm.inspect(device)
    except OSError as e:
        raise MountError(f"can't read {device}: {e.strerror}")
    if v is None:
        raise MountError(f"{device} isn't an NTFS partition")
    status, detail = vm.assess(v)
    if v["type"] != "ntfs":
        raise MountError(f"{device}: {detail}")
    if rw and status != "ready":
        raise MountError(f"won't mount {device} read-write: {detail}. "
                         "Without --rw it can still be mounted for scanning")

    uid, gid = owner()
    opts = f"{'rw' if rw else 'ro'},nosuid,nodev,noexec,uid={uid},gid={gid},umask=077"
    # -i: don't hand over to a /sbin/mount.ntfs3 helper, which could be another driver.
    r = _run(["mount", "-i", "-t", "ntfs3", "-o", opts, "--", device, str(at)])
    if r.returncode:
        why = vm._clean(" ".join(r.stderr.split())).rstrip(".") or f"mount exited with {r.returncode}"
        if "unknown filesystem type" in why:
            why += ". This kernel has no ntfs3 driver. It came with Linux 5.15, but some newer kernels leave it out"
        raise MountError(why)

    st = volume_state(at)
    if (st["fstype"] != "ntfs3" or is_readonly_mount(at) == rw
            or (rw and st["dirty"] is not False)):
        undo = _run(["umount", "--", str(at)])
        raise MountError(f"the mount at {at} isn't what was asked for ({st['fstype']}, "
                         f"{'read-write' if st['rw'] else 'read-only'}), so it was "
                         + ("undone" if not undo.returncode else "refused, but it's still mounted"))
    return v


def find_mounted(target: str, mountinfo: str) -> dict:
    """The NTFS mount at a folder, or of a device. Never any other filesystem."""
    entries = _entries(mountinfo)
    path = os.path.realpath(target)
    hits = [e for e in entries if e["path"] == path]
    if not hits:
        try:
            st = os.stat(path)
            if stat.S_ISBLK(st.st_mode):
                no = f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
                hits = [e for e in entries if e["devno"] == no]
        except OSError:
            pass
    if not hits:
        raise MountError(f"{target} isn't mounted")
    top = hits[-1]           # the last one mounted is the one umount would remove
    if top["fstype"] not in NTFS_FSTYPES:
        raise MountError(f"{target} is {top['fstype']}, not a Windows volume; leaving it alone")
    return top


def unmount(target: str) -> tuple[dict, list[str]]:
    """Unmount, waiting for writes to finish. Returns (what was unmounted,
    other places the same device is still mounted)."""
    m = find_mounted(target, _mountinfo())
    r = _run(["umount", "--", m["path"]])
    if r.returncode:
        why = vm._clean(" ".join(r.stderr.split())).rstrip(".") or f"umount exited with {r.returncode}"
        if "busy" in why:
            why += (". Close any terminal or file manager that's in that folder, stop `serve` if "
                    "it's scanning, then try again")
        raise MountError(why)
    return m, [e["path"] for e in _entries(_mountinfo()) if e["devno"] == m["devno"]]


# --- command line ------------------------------------------------------------

def _need_root() -> None:
    if os.geteuid() != 0:
        raise MountError("mounting needs root: run this with sudo")


def _mount_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="cgscan volumes mount",
        description="Mount the Windows partition with ntfs3, read-only by default. Files belong "
                    "to whoever ran sudo.")
    ap.add_argument("device", nargs="?", help="partition to mount (default: the only one with Windows)")
    ap.add_argument("--at", type=Path, default=DEFAULT_AT, metavar="DIR",
                    help=f"where to mount it (default {DEFAULT_AT})")
    ap.add_argument("--rw", action="store_true",
                    help="read-write, for cleaning. Refused unless Windows was shut down cleanly")
    args = ap.parse_args(argv)
    _need_root()
    device = args.device
    if device is None:
        device = choose(*vm.survey(vm.block_devices(), _mountinfo()))["device"]
    v = mount(device, args.at, args.rw)
    at = os.path.realpath(args.at)
    print(f"{vm._clean(device)} is mounted {'READ-WRITE' if args.rw else 'read-only'} at {vm._clean(at)}")
    print(f"    {vm.assess(v)[1]}")
    py, where = shlex.quote(sys.executable), shlex.quote(at)
    if v["windows"]:
        flags = "--allow-rw --autoruns-only --quarantine" if args.rw else "--autoruns-only"
        print(f"    next:     {py} -m cgscan.cli {where} --windows {flags} --case ~/cases/NAME")
    print(f"    when done: sudo {py} -m cgscan.cli volumes unmount"
          + ("" if at == str(DEFAULT_AT) else f" {where}"))
    return 0


def _unmount_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="cgscan volumes unmount",
                                 description="Unmount a Windows volume.")
    ap.add_argument("target", nargs="?", default=str(DEFAULT_AT),
                    help=f"mount folder or partition (default {DEFAULT_AT})")
    args = ap.parse_args(argv)
    _need_root()
    m, left = unmount(args.target)
    print(f"{vm._clean(m['source'])} is no longer mounted at {vm._clean(m['path'])}")
    if left:
        print(f"warning: still mounted at {vm._clean(', '.join(left))}", file=sys.stderr)
        return 2
    if m["rw"]:
        try:
            v = vm.inspect(m["source"])
        except OSError:
            v = None
        if v:
            print(f"    {vm.assess(v)[1]}")
    return 0


def cli_main(argv: list[str]) -> int:
    try:
        return (_mount_main if argv[0] == "mount" else _unmount_main)(argv[1:])
    except (MountError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
