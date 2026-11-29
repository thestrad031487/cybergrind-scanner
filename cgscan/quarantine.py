"""Quarantine: copy flagged files into an encrypted archive before anything
is deleted, and make every step reversible.

Rules this module sticks to:

* Quarantining never changes the scanned system. It only reads. Deleting
  originals is a separate `remove` step that re-checks every file first.
* Nothing is deleted unless its archived copy has been read back and its
  SHA-256 matches. That means `remove` needs the archive password too.
* Some files are never acted on even with a Malware verdict: registry hives,
  shell history, search indexes and OS folders. The Pass B false positives
  (EICAR string in ConsoleHost_history.txt and Windows.db) are why. These are
  reported as `not_actioned` with a reason.
* One archive per run: <dir>/cgq-<UTC time>-<host>.zip, AES-256 (WinZip AES)
  via pyzipper. Entry names are opaque (files/0001.bin) so the original file
  names don't sit in the zip's plaintext central directory. The manifest
  (manifest.json) is an encrypted entry too.
* Actions (removed, restored) go to a plaintext sidecar log,
  <archive>.log.jsonl. It holds paths and hashes, never file content.

The password comes from CGSCAN_QUARANTINE_PASS (.env) or a prompt on the
terminal. It is never taken from the command line.
"""
from __future__ import annotations
import getpass
import hashlib
import json
import os
import socket
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

try:
    import pyzipper
except ImportError:  # plain scans must keep working without it
    pyzipper = None

from cgscan.core import ScanResult, Verdict

FORMAT = "cgscan-quarantine/1"
PASS_ENV = "CGSCAN_QUARANTINE_PASS"
DEFAULT_DIR = Path(__file__).parent.parent / "data" / "quarantine"
CHUNK = 1024 * 1024
MIN_PASS_LEN = 12

# Paths on a Windows volume we never quarantine or delete, relative to the
# volume root, lowercase, '/'-separated, fnmatch patterns ('*' crosses '/').
# Deleting any of these breaks the OS or destroys evidence, and a hit inside
# them is almost always a string match, not a dropped binary.
WINDOWS_PROTECTED: list[tuple[str, str]] = [
    ("windows/system32/config/*", "registry_hive"),
    ("users/*/ntuser.dat*", "registry_hive"),
    ("users/*/appdata/local/microsoft/windows/usrclass.dat*", "registry_hive"),
    ("windows/serviceprofiles/*/ntuser.dat*", "registry_hive"),
    ("users/*/appdata/roaming/microsoft/windows/powershell/psreadline/*", "shell_history"),
    ("programdata/microsoft/search/*", "search_index"),
    ("users/*/appdata/local/microsoft/windows/explorer/*.db", "explorer_cache"),
    ("windows/system32/*", "os_dir"),
    ("windows/syswow64/*", "os_dir"),
    ("windows/winsxs/*", "os_dir"),
    ("windows/servicing/*", "os_dir"),
    ("windows/boot/*", "os_dir"),
    ("bootmgr", "boot_file"),
    ("efi/*", "boot_file"),
]

# File names never acted on in live (non --windows) mode.
LIVE_PROTECTED_NAMES = {
    ".bash_history": "shell_history",
    ".zsh_history": "shell_history",
    "fish_history": "shell_history",
    ".python_history": "shell_history",
    "consolehost_history.txt": "shell_history",
}
LIVE_PROTECTED_PREFIXES = ("/proc/", "/sys/", "/dev/", "/boot/", "/etc/")


class QuarantineError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _git_rev() -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(Path(__file__).parent), "rev-parse",
                              "--short", "HEAD"], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _rel_parts(root: Path, p: Path) -> tuple[str, ...]:
    return Path(p).relative_to(root).parts


def protected_reason(path: Path, win_root: Path | None = None) -> str | None:
    """Why this file must never be quarantined or deleted, or None."""
    if win_root is not None:
        try:
            rel = "/".join(_rel_parts(win_root, path)).lower()
        except ValueError:
            return "outside_volume"
        for pattern, reason in WINDOWS_PROTECTED:
            if fnmatchcase(rel, pattern):
                return reason
        return None
    s = str(path)
    if s.startswith(LIVE_PROTECTED_PREFIXES):
        return "system_path"
    return LIVE_PROTECTED_NAMES.get(Path(path).name.lower())


def get_password(confirm: bool) -> bytes:
    """Archive password from CGSCAN_QUARANTINE_PASS, else from /dev/tty.
    stdin may be a --files-from list, so the prompt never reads stdin."""
    pw = os.environ.get(PASS_ENV)
    if pw is None:
        try:
            with open("/dev/tty"):
                pass
        except OSError:
            raise QuarantineError(f"no terminal for a password prompt; set {PASS_ENV} in .env")
        for attempt in range(3):
            pw = getpass.getpass("Quarantine password: ")
            problem = _password_problem(pw, confirm)
            if problem is None and confirm and getpass.getpass("Repeat password: ") != pw:
                problem = "passwords don't match"
            if problem is None:
                return pw.encode("utf-8")
            print(f"  {problem}, try again", file=__import__("sys").stderr)
        raise QuarantineError("no usable password after 3 tries")
    problem = _password_problem(pw, confirm)
    if problem:
        raise QuarantineError(f"{PASS_ENV}: {problem}")
    return pw.encode("utf-8")


def _password_problem(pw: str, new_archive: bool) -> str | None:
    if not pw:
        return "empty password"
    if new_archive and len(pw) < MIN_PASS_LEN:
        return f"password must be at least {MIN_PASS_LEN} characters"
    return None


def check_dest(qdir: Path, scan_root: Path | None) -> None:
    """The archive must not land on the volume being scanned."""
    if scan_root is None:
        return
    q = qdir.resolve()
    r = scan_root.resolve()
    if q == r or r in q.parents:
        raise QuarantineError(f"quarantine dir {q} is inside the scan target {r}")


def select(results: list[ScanResult], min_verdict: Verdict,
           win_root: Path | None = None) -> tuple[list[ScanResult], list[dict]]:
    """Split flagged results into (to quarantine, not actioned)."""
    take, skipped = [], []
    for r in results:
        if r.verdict < min_verdict:
            continue
        reason = protected_reason(r.path, win_root)
        if reason:
            skipped.append({"path": str(r.path), "verdict": r.verdict.label(),
                            "reason": reason})
        else:
            take.append(r)
    return take, skipped


@dataclass
class QuarantineReport:
    archive: str | None = None
    quarantined: list[dict] = field(default_factory=list)
    not_actioned: list[dict] = field(default_factory=list)
    failed: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"archive": self.archive, "quarantined": self.quarantined,
                "not_actioned": self.not_actioned, "failed": self.failed}


def _need_pyzipper() -> None:
    if pyzipper is None:
        raise QuarantineError("pyzipper is not installed (.venv/bin/pip install pyzipper)")


def _open_zip_w(path: Path, password: bytes):
    _need_pyzipper()
    z = pyzipper.AESZipFile(path, "x", compression=pyzipper.ZIP_DEFLATED,
                            encryption=pyzipper.WZ_AES)
    z.setpassword(password)
    z.setencryption(pyzipper.WZ_AES, nbits=256)
    return z


def _copy_in(z, entry: str, src: Path) -> tuple[str, int, os.stat_result]:
    """Stream src into the archive, hashing as we go. Opens with O_NOFOLLOW
    so a file swapped for a symlink after the scan isn't followed."""
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise QuarantineError("not a regular file")
        h = hashlib.sha256()
        size = 0
        with z.open(entry, "w") as w:
            while chunk := f.read(CHUNK):
                h.update(chunk)
                w.write(chunk)
                size += len(chunk)
    return h.hexdigest(), size, st


def _hash_entry(z, entry: str) -> str:
    h = hashlib.sha256()
    with z.open(entry) as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def quarantine(results: list[ScanResult], password: bytes, qdir: Path = DEFAULT_DIR, *,
               min_verdict: Verdict = Verdict.MALWARE, mode: str = "files",
               win_root: Path | None = None, drive: str = "C:") -> QuarantineReport:
    """Copy every selected file into one new encrypted archive, then read the
    archive back and verify each copy. Returns what happened per file."""
    from cgscan.offline import to_windows_path

    take, skipped = select(results, min_verdict, win_root)
    rep = QuarantineReport(not_actioned=skipped)
    if not take:
        return rep
    _need_pyzipper()

    qdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    host = socket.gethostname().split(".")[0] or "host"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = qdir / f"cgq-{stamp}-{host}.zip"
    n = 1
    while archive.exists():
        n += 1
        archive = qdir / f"cgq-{stamp}-{host}-{n}.zip"

    items = []
    old_umask = os.umask(0o077)
    try:
        with _open_zip_w(archive, password) as z:
            for i, r in enumerate(take, 1):
                item_id = f"{i:04d}"
                entry = f"files/{item_id}.bin"
                try:
                    sha, size, st = _copy_in(z, entry, r.path)
                except (OSError, QuarantineError) as e:
                    rep.failed.append({"path": str(r.path), "error": str(e)})
                    continue
                item = {
                    "id": item_id,
                    "entry": entry,
                    "path": str(r.path),
                    "sha256": sha,
                    "size": size,
                    "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc)
                                     .isoformat(timespec="seconds"),
                    "mode": stat.S_IMODE(st.st_mode),
                    "verdict": r.verdict.label(),
                    "properties": [{"name": p.name, "weight": p.weight.label(),
                                    "detail": p.detail} for p in r.properties],
                    "quarantined": _now(),
                }
                if win_root is not None:
                    item["rel_path"] = "/".join(_rel_parts(win_root, r.path))
                    item["win_path"] = to_windows_path(win_root, r.path, drive)
                items.append(item)
            manifest = {
                "format": FORMAT,
                "created": _now(),
                "host": socket.gethostname(),
                "tool": "cybergrind-scanner",
                "git": _git_rev(),
                "mode": mode,
                "scan_root": str(win_root) if win_root is not None else None,
                "drive": drive if win_root is not None else None,
                "items": items,
            }
            z.writestr("manifest.json", json.dumps(manifest, indent=2))
    finally:
        os.umask(old_umask)

    # Read back. Anything that doesn't verify is reported, and `remove`
    # will refuse it anyway because it re-verifies before deleting.
    with open_archive(archive, password) as (z, _):
        for item in items:
            ok = _hash_entry(z, item["entry"]) == item["sha256"]
            rec = {k: item[k] for k in ("id", "path", "sha256", "verdict")}
            if "win_path" in item:
                rec["win_path"] = item["win_path"]
            if ok:
                rep.quarantined.append(rec)
            else:
                rep.failed.append({"path": item["path"], "error": "archive copy failed verification"})
    rep.archive = str(archive)
    log_action(archive, "created", items=len(items))
    return rep


# --- reading archives -------------------------------------------------------

class open_archive:
    """Context manager: (zipfile, manifest). Raises QuarantineError on a bad
    password or a non-cgscan archive."""

    def __init__(self, path: Path, password: bytes, formats: tuple[str, ...] = (FORMAT,)):
        self.path = Path(path)
        self.password = password
        self.formats = formats

    def __enter__(self):
        _need_pyzipper()
        try:
            self.z = pyzipper.AESZipFile(self.path)
        except (OSError, pyzipper.BadZipFile) as e:
            raise QuarantineError(f"cannot open {self.path}: {e}")
        self.z.setpassword(self.password)
        try:
            manifest = json.loads(self.z.read("manifest.json"))
        except RuntimeError:
            self.z.close()
            raise QuarantineError("wrong password")
        except KeyError:
            self.z.close()
            raise QuarantineError("not a cgscan quarantine archive (no manifest)")
        if manifest.get("format") not in self.formats:
            self.z.close()
            raise QuarantineError(f"unknown archive format {manifest.get('format')!r}")
        return self.z, manifest

    def __exit__(self, *exc):
        self.z.close()


def log_path(archive: Path) -> Path:
    return Path(str(archive) + ".log.jsonl")


def log_action(archive: Path, action: str, **fields) -> None:
    rec = {"time": _now(), "action": action, **fields}
    fd = os.open(log_path(archive), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(rec) + "\n")


def read_log(archive: Path) -> list[dict]:
    p = log_path(archive)
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def item_status(archive: Path) -> dict[str, str]:
    """id -> 'pending_delete' | 'removed' | 'restored' (latest action wins).
    An 'extracted' copy (restore --to) says nothing about the original, so
    it doesn't change the status."""
    status: dict[str, str] = {}
    for rec in read_log(archive):
        if rec.get("action") in ("removed", "restored") and "id" in rec:
            status[rec["id"]] = rec["action"]
    return status


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def current_path(item: dict, manifest: dict, root: Path | None) -> Path:
    """Where the original lives now. A Windows volume may be mounted somewhere
    else at remove/restore time, so --root remaps rel_path onto it."""
    if root is not None and item.get("rel_path"):
        return Path(root) / PurePosixPath(item["rel_path"])
    return Path(item["path"])


def _inside(root: Path, p: Path) -> bool:
    """True if p's real parent directory is under root (no junction escapes)."""
    real_parent = Path(os.path.realpath(p.parent))
    r = Path(os.path.realpath(root))
    return real_parent == r or r in real_parent.parents


def _pick(manifest: dict, ids: list[str] | None) -> list[dict]:
    items = manifest["items"]
    if not ids:
        return items
    want = {i.zfill(4) for i in ids}
    picked = [it for it in items if it["id"] in want]
    missing = want - {it["id"] for it in picked}
    if missing:
        raise QuarantineError(f"no such item id(s): {', '.join(sorted(missing))}")
    return picked


@dataclass
class Planned:
    item: dict
    path: Path
    problem: str | None  # None = ok to act


def plan_remove(archive: Path, password: bytes, *, root: Path | None = None,
                ids: list[str] | None = None, skip_volume_check: bool = False) -> list[Planned]:
    """Check every item before anything is deleted:
    archived copy verifies, original still exists, is a regular file with the
    same SHA-256, sits on a writable filesystem, and isn't protected."""
    status = item_status(archive)
    out = []
    with open_archive(archive, password) as (z, manifest):
        scan_root = root if root is not None else (
            Path(manifest["scan_root"]) if manifest.get("scan_root") else None)
        if scan_root is not None and not (os.statvfs(scan_root).f_flag & os.ST_RDONLY):
            # Deleting from a Windows volume: only if NTFS says it's clean.
            from cgscan.offline import VolumeError, require_clean_volume
            try:
                require_clean_volume(scan_root, skip_volume_check)
            except VolumeError as e:
                raise QuarantineError(str(e))
        for item in _pick(manifest, ids):
            p = current_path(item, manifest, root)
            out.append(Planned(item, p, _remove_problem(z, item, p, scan_root,
                                                        status.get(item["id"]))))
    return out


def _remove_problem(z, item, p: Path, scan_root: Path | None, done: str | None) -> str | None:
    if done == "removed":
        return "already removed"
    if _hash_entry(z, item["entry"]) != item["sha256"]:
        return "archived copy failed verification"
    if scan_root is not None and not _inside(scan_root, p):
        return "path resolves outside the volume"
    reason = protected_reason(p, scan_root) if scan_root is not None else protected_reason(p)
    if reason:
        return f"protected ({reason})"
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return "original no longer exists"
    except OSError as e:
        return f"cannot stat: {e}"
    if not stat.S_ISREG(st.st_mode):
        return "no longer a regular file"
    try:
        if _sha256_file(p) != item["sha256"]:
            return "original changed since quarantine"
    except OSError as e:
        return f"cannot read: {e}"
    if os.statvfs(p.parent).f_flag & os.ST_RDONLY:
        return "filesystem is read-only (remount rw to delete)"
    return None


def do_remove(archive: Path, plan: list[Planned]) -> list[dict]:
    done = []
    for pl in plan:
        if pl.problem:
            continue
        try:
            os.unlink(pl.path)
        except OSError as e:
            pl.problem = f"unlink failed: {e}"
            continue
        log_action(archive, "removed", id=pl.item["id"], path=str(pl.path),
                   sha256=pl.item["sha256"])
        done.append({"id": pl.item["id"], "path": str(pl.path)})
    return done


def restore(archive: Path, password: bytes, *, to: Path | None = None,
            root: Path | None = None, ids: list[str] | None = None,
            force: bool = False) -> tuple[list[dict], list[dict]]:
    """Put files back (to their original path, or under `to`). Each copy is
    verified against its manifest hash before it's moved into place."""
    restored, failed = [], []
    with open_archive(archive, password) as (z, manifest):
        for item in _pick(manifest, ids):
            if to is not None:
                rel = item.get("rel_path") or Path(item["path"]).name
                dest = Path(to) / f"{item['id']}" / PurePosixPath(rel).name
            else:
                dest = current_path(item, manifest, root)
            try:
                vol = root if root is not None else (
                    Path(manifest["scan_root"]) if manifest.get("scan_root") else None)
                if to is None and vol is not None and not _inside(vol, dest):
                    raise QuarantineError("destination resolves outside the volume (junction?)")
                if (dest.exists() or dest.is_symlink()) and not force:
                    raise QuarantineError("destination exists (use --force)")
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = dest.with_name(f".{dest.name}.cgq-{item['id']}.tmp")
                h = hashlib.sha256()
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    with os.fdopen(fd, "wb") as out, z.open(item["entry"]) as src:
                        while chunk := src.read(CHUNK):
                            h.update(chunk)
                            out.write(chunk)
                    if h.hexdigest() != item["sha256"]:
                        raise QuarantineError("archived copy failed verification")
                    # Restore permission bits, minus setuid/setgid/sticky.
                    os.chmod(tmp, item.get("mode", 0o600) & 0o777)
                    os.replace(tmp, dest)
                except BaseException:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
            except (OSError, QuarantineError) as e:
                failed.append({"id": item["id"], "path": str(dest), "error": str(e)})
                continue
            log_action(archive, "extracted" if to is not None else "restored",
                       id=item["id"], path=str(dest), sha256=item["sha256"])
            restored.append({"id": item["id"], "path": str(dest)})
    return restored, failed


# --- `cgscan.cli quarantine ...` -------------------------------------------

def cli_main(argv: list[str]) -> int:
    import argparse
    import sys
    from cgscan.config import load_env

    ap = argparse.ArgumentParser(prog="cgscan quarantine",
                                 description="list, restore or remove quarantined files")
    sub = ap.add_subparsers(dest="action", required=True)
    p_list = sub.add_parser("list", help="show what's in an archive")
    p_rest = sub.add_parser("restore", help="put files back")
    p_rm = sub.add_parser("remove", help="delete the originals of quarantined files")
    for p in (p_list, p_rest, p_rm):
        p.add_argument("archive", type=Path)
        p.add_argument("--json", action="store_true")
    for p in (p_rest, p_rm):
        p.add_argument("--id", action="append", dest="ids", metavar="ID",
                       help="only this item (repeatable); default all")
        p.add_argument("--root", type=Path,
                       help="where the Windows volume is mounted now, if not where it was scanned")
    p_rest.add_argument("--to", type=Path, help="restore under this folder instead of the original path")
    p_rest.add_argument("--force", action="store_true", help="overwrite an existing destination")
    p_rm.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p_rm.add_argument("--dry-run", action="store_true", help="check everything, delete nothing")
    p_rm.add_argument("--skip-volume-check", action="store_true",
                      help="don't refuse when the NTFS dirty flag can't be read")
    args = ap.parse_args(argv)

    load_env()
    try:
        password = get_password(confirm=False)
        if args.action == "list":
            return _cli_list(args, password)
        if args.action == "restore":
            restored, failed = restore(args.archive, password, to=args.to, root=args.root,
                                       ids=args.ids, force=args.force)
            if args.json:
                print(json.dumps({"restored": restored, "failed": failed}, indent=2))
            else:
                for r in restored:
                    tag = "EXTRACTED" if args.to is not None else "RESTORED"
                    print(f"[{tag}] {r['id']} -> {r['path']}")
                for f in failed:
                    print(f"[FAILED]   {f['id']} {f['path']}: {f['error']}", file=sys.stderr)
            return 2 if failed else 0
        return _cli_remove(args, password)
    except QuarantineError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _cli_list(args, password: bytes) -> int:
    status = item_status(args.archive)
    with open_archive(args.archive, password) as (_, manifest):
        if args.json:
            for it in manifest["items"]:
                it["status"] = status.get(it["id"], "pending_delete")
            print(json.dumps(manifest, indent=2))
            return 0
        print(f"{args.archive}\n  created {manifest['created']} on {manifest['host']}, "
              f"mode {manifest['mode']}, scan root {manifest.get('scan_root')}")
        for it in manifest["items"]:
            shown = it.get("win_path") or it["path"]
            names = ", ".join(p["name"] for p in it["properties"])
            print(f"  {it['id']}  {status.get(it['id'], 'pending_delete'):<14} "
                  f"{it['verdict']:<10} {shown}\n        sha256 {it['sha256']}  [{names}]")
    return 0


def confirm_on_tty(prompt: str, tty: str = "/dev/tty") -> str | None:
    """Ask on the terminal, not stdin. None if there is no terminal.
    Separate read and write handles: text-mode 'r+' fails on a tty because
    it isn't seekable."""
    try:
        # Open the read side first: a "w" open would create a missing path.
        with open(tty) as inp, open(tty, "w") as out:
            out.write(prompt)
            out.flush()
            return inp.readline().strip()
    except OSError:
        return None


def _cli_remove(args, password: bytes) -> int:
    import sys
    plan = plan_remove(args.archive, password, root=args.root, ids=args.ids,
                       skip_volume_check=args.skip_volume_check)
    ok = [p for p in plan if p.problem is None]
    for p in plan:
        shown = p.item.get("win_path") or p.path
        tag = "WILL DELETE" if p.problem is None else "SKIP"
        extra = f" ({p.problem})" if p.problem else ""
        print(f"[{tag}] {p.item['id']} {shown} -> {p.path}{extra}", file=sys.stderr)
    if not ok:
        print("nothing to delete", file=sys.stderr)
        return 2 if any(p.problem != "already removed" for p in plan) else 0
    if args.dry_run:
        return 0
    if not args.yes:
        answer = confirm_on_tty(f"Delete {len(ok)} file(s)? Type 'delete' to confirm: ")
        if answer is None:
            print("error: no terminal to confirm on; pass --yes", file=sys.stderr)
            return 2
        if answer != "delete":
            print("aborted", file=sys.stderr)
            return 1
    done = do_remove(args.archive, plan)
    if args.json:
        print(json.dumps({"removed": done,
                          "skipped": [{"id": p.item["id"], "path": str(p.path),
                                       "reason": p.problem} for p in plan if p.problem]},
                         indent=2))
    else:
        for d in done:
            print(f"[REMOVED] {d['id']} {d['path']}")
    return 0 if all(p.problem in (None, "already removed") for p in plan) else 2
