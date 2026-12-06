"""Offline remediation: undo the persistence that autoruns found, on a
mounted Windows volume, with a full backup first.

Roadmap step 3, pass B. This is the only part of the tool that writes to
a Windows system's registry, so it is deliberately narrow and paranoid:

* It only acts on autoruns entries whose target the scan called Malware
  (plus Suspicious with --include-suspicious), and on Defender exclusions
  that cover one of those targets (or all of them with --exclusions all).
  It never touches the malware files themselves; that's quarantine's job.
* Hives are never edited where they lie. Each one is copied out (with its
  transaction logs replayed if it's dirty, and the header checksum fixed,
  which regipy's replay forgets), edited with hivex, committed, re-read with
  regipy to verify, and only then written back over the original, in place,
  so the file keeps its NTFS security descriptor.
* Before anything on the volume changes, the original hives, their .LOG
  files, and every file to be deleted go into an encrypted archive whose
  copies are read back and hash-checked. `remediate undo` puts them back.
* It refuses read-only mounts and hibernated (Fast Startup) volumes, and asks
  you to type "remediate" unless --yes.
* Every plan has a fingerprint. --expect-plan makes the run refuse unless
  the plan it works out now is exactly the one you reviewed (the web UI
  always passes it). A dry run with --case saves the plan to CASE/plans/.

What each finding turns into:
  Run/RunOnce/Windows Load/IFEO Debugger value .. value deleted
  user Winlogon Shell override ................... value deleted
  machine Winlogon Shell/Userinit ................ reset to the Windows default
  service / driver ............................... Start set to 4 (disabled)
  scheduled task ................................. XML deleted, TaskCache Tree,
                                                   Tasks and trigger-index keys deleted
  Startup folder file ............................ deleted
  Defender exclusion ............................. value deleted
  AppInit_DLLs / BootExecute ..................... reported, left for a human
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import shutil
import socket
import struct
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from cgscan import quarantine as qt

FORMAT = "cgscan-remediation/1"
DEFAULT_DIR = Path(__file__).parent.parent / "data" / "remediation"
TASKCACHE = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache"
TASK_INDEXES = ("Plain", "Logon", "Boot", "Maintenance")
WINLOGON_RESET = {"shell": "explorer.exe", "userinit": "C:\\Windows\\system32\\userinit.exe,"}
REG_SZ, REG_DWORD = 1, 4
HIBERNATED_MAGIC = (b"hibr", b"wake", b"rstr", b"HIBR", b"WAKE", b"RSTR")
FINGERPRINT_FIELDS = ("id", "kind", "reason", "hive", "key", "value", "data", "file", "task")


class RemediationError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


# --- hive header -------------------------------------------------------------

def header_checksum(hdr: bytes) -> int:
    x = 0
    for i in range(0, 508, 4):
        x ^= struct.unpack_from("<I", hdr, i)[0]
    return 0xFFFFFFFE if x == 0xFFFFFFFF else (1 if x == 0 else x)


def fix_header_checksum(path: Path) -> None:
    """regipy's log replay updates the sequence numbers but leaves the old
    checksum. hivex, and Windows at boot, reject that."""
    with open(path, "r+b") as f:
        hdr = f.read(512)
        f.seek(508)
        f.write(struct.pack("<I", header_checksum(hdr)))


def header_state(path: Path) -> dict:
    with open(path, "rb") as f:
        hdr = f.read(512)
    if hdr[:4] != b"regf":
        raise RemediationError(f"{path}: not a registry hive")
    p, s = struct.unpack_from("<II", hdr, 4)
    return {"primary": p, "secondary": s, "clean": p == s,
            "checksum_ok": struct.unpack_from("<I", hdr, 508)[0] == header_checksum(hdr)}


# --- planning ----------------------------------------------------------------

@dataclass
class Action:
    id: str
    kind: str            # delete_value | set_value | delete_task | delete_file | manual
    reason: str
    hive: str | None = None
    key: str | None = None
    value: str | None = None
    data: object = None  # new data for set_value
    file: str | None = None
    task: str | None = None
    status: str = "planned"
    old: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if v not in (None, {}, [])}
        return d


def _covers(exclusion: str, win_path: str) -> bool:
    e = exclusion.rstrip("\\").lower()
    p = win_path.lower()
    return p == e or p.startswith(e + "\\")


def plan_fingerprint(actions: list[Action], *, include_suspicious: bool, exclusions: str) -> str:
    """sha256 over what the plan would do and why, in a stable form. Status
    and before-values aren't part of it; ids are, so the UI and the CLI agree
    on which change is which."""
    body = {"format": FORMAT, "include_suspicious": bool(include_suspicious), "exclusions": exclusions,
            "actions": [{k: getattr(a, k) for k in FINGERPRINT_FIELDS} for a in actions]}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def plan(rep, *, include_suspicious: bool = False, exclusions: str = "linked") -> list[Action]:
    """Turn a linked AutorunsReport into the list of changes to make."""
    wanted = {"Malware"} | ({"Suspicious"} if include_suspicious else set())
    actions: list[Action] = []
    seen: set[tuple] = set()
    flagged_targets: list[str] = []

    def add(**kw):
        sig = (kw.get("kind"), kw.get("hive"), (kw.get("key") or "").lower(),
               (kw.get("value") or "").lower(), kw.get("file"), (kw.get("task") or "").lower())
        if sig in seen:
            return
        seen.add(sig)
        actions.append(Action(id=f"{len(actions) + 1:03d}", **kw))

    for e in rep.entries:
        if e.verdict not in wanted:
            continue
        flagged_targets += [t.win_path for t in e.targets if t.role in ("image", "dll", "argument")]
        why = f"{e.location} '{e.name}' -> " + ", ".join(t.win_path for t in e.targets) + f" ({e.verdict})"
        src = e.source or {}
        if e.category in ("run_key", "ifeo") and src.get("hive"):
            add(kind="delete_value", reason=why, hive=src["hive"], key=src["key"], value=src["value"])
        elif e.category == "winlogon" and src.get("hive"):
            if src["hive"].startswith("NTUSER:"):
                add(kind="delete_value", reason=why, hive=src["hive"], key=src["key"], value=src["value"])
            else:
                default = WINLOGON_RESET.get(src["value"].lower())
                if default:
                    add(kind="set_value", reason=why, hive=src["hive"], key=src["key"],
                        value=src["value"], data=default)
                else:
                    add(kind="manual", reason=why + " (Winlogon value with no known default)")
        elif e.category in ("service", "driver") and src.get("hive"):
            add(kind="set_value", reason=why, hive="SYSTEM", key=src["key"], value="Start", data=4)
        elif e.category == "task" and src.get("task"):
            add(kind="delete_task", reason=why, hive="SOFTWARE", task=src["task"], file=src.get("file"))
        elif e.category == "startup" and src.get("file"):
            add(kind="delete_file", reason=why, file=src["file"])
        else:
            add(kind="manual", reason=why + f" ({e.category}: not automated)")

    if exclusions != "none":
        for x in rep.defender_exclusions:
            linked = (x["type"] == "paths" and any(_covers(x["value"], t) for t in flagged_targets)) or (
                x["type"] == "processes" and any(PureWindowsPath(t).name.lower() == x["value"].lower()
                                                 for t in flagged_targets))
            if exclusions == "all" or linked:
                add(kind="delete_value", hive=x.get("hive", "SOFTWARE"), key=x["key"], value=x["value"],
                    reason=f"Defender exclusion ({x['type']}): {x['value']}"
                           + (" covers a flagged file" if linked else ""))
    return actions


# --- pre-flight ----------------------------------------------------------------

def hibernated(root: Path) -> bool:
    """True if hiberfil.sys holds a hibernation image Windows would resume from.
    Lists the root fresh each time (no cached listing): the web UI asks this
    from a long-running process while volumes get remounted."""
    with os.scandir(root) as it:
        hib = next((Path(e.path) for e in it if e.name.lower() == "hiberfil.sys"
                    and e.is_file(follow_symlinks=False)), None)
    if hib is None or hib.stat().st_size < 4:
        return False
    with open(hib, "rb") as f:
        return f.read(4) in HIBERNATED_MAGIC


def check_volume(root: Path, skip_volume_check: bool = False) -> None:
    if os.statvfs(root).f_flag & os.ST_RDONLY:
        raise RemediationError(f"{root} is mounted read-only; remount read-write to remediate")
    from cgscan.offline import VolumeError, require_clean_volume
    try:
        require_clean_volume(root, skip_volume_check)
    except VolumeError as e:
        raise RemediationError(str(e))
    if hibernated(root):
        raise RemediationError("volume is hibernated (Fast Startup or sleep-to-disk): Windows "
                                   "would resume from memory and overwrite any changes. Boot it "
                                   "and shut down fully (shutdown /s /t 0), or disable Fast Startup")


def require_hivex() -> None:
    try:
        import hivex  # noqa: F401
    except ImportError:
        raise RemediationError("hive editing needs hivex's Python bindings (Debian: apt install "
                               "python3-hivex, then use a venv with --system-site-packages)")


# --- editing one hive ------------------------------------------------------------

class HiveEdit:
    """A verified, edited copy of one hive, ready to install."""

    def __init__(self, label: str, path: Path, workdir: Path):
        self.label = label
        self.path = Path(path)
        self.work = Path(workdir) / (label.replace(":", "_") + ".hive")
        self.before = header_state(self.path)
        self.logs = self._logs()
        self.replayed = False

    def _logs(self) -> list[Path]:
        from cgscan.autoruns import ci_path
        out = []
        for suffix in (".LOG1", ".LOG2"):
            p = ci_path(self.path.parent, self.path.name + suffix)
            if p is not None and p.is_file():
                out.append(p)
        return out

    def prepare(self) -> None:
        """Copy out; replay logs if dirty; fix the checksum."""
        if self.before["clean"]:
            shutil.copyfile(self.path, self.work)
        else:
            from regipy.recovery import apply_transaction_logs
            nonempty = [l for l in self.logs if l.stat().st_size > 0]
            if not nonempty:
                raise RemediationError(f"{self.label} is dirty and has no transaction logs; "
                                       "boot Windows once and shut down cleanly first")
            attempts = ([(nonempty[0], nonempty[1])] if len(nonempty) == 2 else []) + \
                       [(l, None) for l in nonempty]
            err = None
            for primary, secondary in attempts:
                try:
                    if self.work.exists():
                        self.work.unlink()
                    apply_transaction_logs(str(self.path), str(primary),
                                           secondary_log_path=str(secondary) if secondary else None,
                                           restored_hive_path=str(self.work))
                    break
                except Exception as e:
                    err = e
            else:
                raise RemediationError(f"{self.label}: transaction log replay failed: {err}")
            self.replayed = True
        fix_header_checksum(self.work)

    def apply(self, actions: list[Action]) -> None:
        import hivex
        h = hivex.Hivex(str(self.work), write=True)
        for a in actions:
            try:
                if a.kind == "delete_task":
                    self._delete_task(h, a)
                else:
                    node = _walk(h, a.key)
                    if node is None:
                        a.status = "not_found"
                        continue
                    old = _get_value(h, node, a.value)
                    if a.kind == "delete_value":
                        if old is None:
                            a.status = "not_found"
                            continue
                        keep = [{"key": h.value_key(v), "t": h.value_type(v)[0],
                                 "value": h.value_value(v)[1]}
                                for v in h.node_values(node) if h.value_key(v).lower() != a.value.lower()]
                        h.node_set_values(node, keep)
                    elif a.kind == "set_value":
                        if isinstance(a.data, int):
                            new = {"key": a.value, "t": REG_DWORD, "value": struct.pack("<I", a.data)}
                        else:
                            new = {"key": a.value, "t": REG_SZ,
                                   "value": (str(a.data) + "\0").encode("utf-16-le")}
                        h.node_set_value(node, new)
                    if old is not None:
                        a.old = {"type": old[0], "data_hex": old[1].hex()}
                    a.status = "edited"
            except RuntimeError as e:
                a.status = "failed"
                a.old = {"error": str(e)}
        h.commit(None)
        fix_header_checksum(self.work)  # hivex sets it, but be certain

    def _delete_task(self, h, a: Action) -> None:
        tree = _walk(h, TASKCACHE + "\\Tree" + a.task)
        if tree is None:
            a.status = "not_found" if not a.file else "edited"
            return
        raw = _get_value(h, tree, "Id")
        guid = raw[1].decode("utf-16-le", "replace").rstrip("\x00") if raw else None
        removed = []
        if guid:
            for sub in ("Tasks",) + TASK_INDEXES:
                n = _walk(h, f"{TASKCACHE}\\{sub}\\{guid}")
                if n is not None:
                    h.node_delete_child(n)
                    removed.append(sub)
        tree = _walk(h, TASKCACHE + "\\Tree" + a.task)
        h.node_delete_child(tree)
        removed.append("Tree")
        a.old = {"guid": guid, "keys_removed": removed}
        a.status = "edited"

    def verify(self, actions: list[Action]) -> None:
        """Re-read the edited copy with a different parser (regipy)."""
        st = header_state(self.work)
        if not (st["clean"] and st["checksum_ok"]):
            raise RemediationError(f"{self.label}: edited hive header is not consistent: {st}")
        from regipy.registry import RegistryHive
        hv = RegistryHive(str(self.work))
        n = sum(1 for _ in hv.get_key("\\").iter_subkeys())
        if n == 0:
            raise RemediationError(f"{self.label}: edited hive has an empty root")
        for a in actions:
            if a.status != "edited":
                continue
            if a.kind == "delete_task":
                guid = a.old.get("guid")
                paths = [TASKCACHE + "\\Tree" + a.task] + (
                    [f"{TASKCACHE}\\{sub}\\{guid}" for sub in ("Tasks",) + TASK_INDEXES] if guid else [])
                gone = all(_regipy_missing(hv, x) for x in paths)
            else:
                k = _regipy_key(hv, a.key)
                vals = {v.name.lower(): v.value for v in k.iter_values()} if k is not None else {}
                if a.kind == "delete_value":
                    gone = a.value.lower() not in vals
                else:
                    got = vals.get(a.value.lower())
                    gone = (got == a.data) or (isinstance(got, str) and got.rstrip("\x00") == a.data)
            if not gone:
                raise RemediationError(f"{self.label}: change {a.id} not visible after commit")
            a.status = "verified"


def _walk(h, path: str | None):
    node = h.root()
    for part in [p for p in (path or "").split("\\") if p]:
        node = h.node_get_child(node, part)
        if not node:
            return None
    return node


def _get_value(h, node, name: str):
    try:
        v = h.node_get_value(node, name)
    except RuntimeError:     # hivex reports "not found" as RuntimeError('Success')
        return None
    if not v:
        return None
    return h.value_value(v)


def _regipy_key(hv, path: str):
    try:
        return hv.get_key("\\" + path.strip("\\"))
    except Exception:
        return None


def _regipy_missing(hv, path: str) -> bool:
    return _regipy_key(hv, path) is None


# --- archive -------------------------------------------------------------------

def _rel(root: Path, p: Path) -> str:
    return "/".join(Path(p).relative_to(root).parts)


def _write_archive(archive: Path, password: bytes, manifest: dict, blobs: list[tuple[str, Path]]):
    with qt._open_zip_w(archive, password) as z:
        for entry, src in blobs:
            with open(src, "rb") as f, z.open(entry, "w") as w:
                while chunk := f.read(1024 * 1024):
                    w.write(chunk)
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
    with qt.open_archive(archive, password, formats=(FORMAT,)) as (z, m):
        for entry, src in blobs:
            if qt._hash_entry(z, entry) != _sha256(src):
                raise RemediationError(f"backup of {src} failed verification")


def _overwrite_in_place(dest: Path, src: Path | None, size_if_empty: int = 0) -> None:
    """Replace dest's content without replacing the file, so its NTFS
    security descriptor and attributes stay as Windows set them."""
    with open(dest, "r+b") as out:
        if src is None:
            out.truncate(size_if_empty)
        else:
            with open(src, "rb") as f:
                shutil.copyfileobj(f, out, 1024 * 1024)
            out.truncate()
        out.flush()
        os.fsync(out.fileno())


# --- doing it --------------------------------------------------------------------

@dataclass
class Result:
    archive: str | None
    actions: list[Action]
    hives: dict


def apply(root: Path, rep, actions: list[Action], password: bytes,
          archive_dir: Path = DEFAULT_DIR, skip_volume_check: bool = False) -> Result:
    root = Path(root)
    check_volume(root, skip_volume_check)
    require_hivex()
    qt.check_dest(archive_dir, root)
    reg = [a for a in actions if a.hive and a.kind in ("delete_value", "set_value", "delete_task")]
    files = [a for a in actions if a.kind in ("delete_task", "delete_file") and a.file]
    for a in actions:
        if a.kind == "manual":
            a.status = "manual"

    tmp = Path(tempfile.mkdtemp(prefix="cgscan-remediate-"))
    try:
        # 1. Build and verify every edited hive before touching the volume.
        edits: dict[str, HiveEdit] = {}
        for label in sorted({a.hive for a in reg}):
            hp = rep.hive_files.get(label)
            if not hp:
                for a in reg:
                    if a.hive == label:
                        a.status = "failed"
                        a.old = {"error": f"hive {label} not found on volume"}
                continue
            he = HiveEdit(label, Path(hp), tmp)
            he.prepare()
            mine = [a for a in reg if a.hive == label]
            he.apply(mine)
            he.verify(mine)
            edits[label] = he

        # 2. Back up everything that will change, then check the backup.
        archive_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        host = socket.gethostname().split(".")[0] or "host"
        archive = archive_dir / f"cgr-{stamp}-{host}.zip"
        blobs: list[tuple[str, Path]] = []
        hives_meta: dict = {}
        for label, he in edits.items():
            n = len(blobs) + 1
            blobs.append((f"files/{n:04d}.bin", he.path))
            logs = []
            for lg in he.logs:
                m = len(blobs) + 1
                blobs.append((f"files/{m:04d}.bin", lg))
                logs.append({"rel": _rel(root, lg), "entry": f"files/{m:04d}.bin",
                             "size": lg.stat().st_size, "sha256": _sha256(lg)})
            hives_meta[label] = {
                "rel": _rel(root, he.path), "entry": f"files/{n:04d}.bin",
                "sha256_before": _sha256(he.path), "sha256_after": _sha256(he.work),
                "was_dirty": not he.before["clean"], "replayed": he.replayed, "logs": logs,
            }
        files_meta = []
        for a in files:
            p = Path(a.file)
            if not p.is_file() or p.is_symlink():
                continue
            m = len(blobs) + 1
            blobs.append((f"files/{m:04d}.bin", p))
            files_meta.append({"action": a.id, "rel": _rel(root, p), "entry": f"files/{m:04d}.bin",
                               "sha256": _sha256(p), "mode": p.stat().st_mode & 0o777})
        manifest = {"format": FORMAT, "created": _now(), "host": socket.gethostname(),
                    "git": qt._git_rev(), "root": str(root), "hives": hives_meta,
                    "files": files_meta, "actions": [a.to_dict() for a in actions]}
        old_umask = os.umask(0o077)
        try:
            _write_archive(archive, password, manifest, blobs)
        finally:
            os.umask(old_umask)
        qt.log_action(archive, "created", hives=list(hives_meta), files=len(files_meta))

        # 3. Install. Hives first, then logs (a replayed hive's logs are now
        #    stale: emptied so Windows can't replay them over our edit), then files.
        try:
            _install(root, edits, files, hives_meta, archive)
        except Exception as e:
            raise RemediationError(f"install stopped part-way ({type(e).__name__}: {e}). The "
                                   f"volume may be partly changed: run `remediate undo {archive}`") from e
        return Result(str(archive), actions, hives_meta)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _install(root: Path, edits: dict, files: list, hives_meta: dict, archive: Path) -> None:
    for label, he in edits.items():
        _overwrite_in_place(he.path, he.work)
        if _sha256(he.path) != hives_meta[label]["sha256_after"]:
            raise RemediationError(f"{label}: installed hive doesn't match the verified copy; "
                                   f"run `remediate undo {archive}`")
        if he.replayed:
            for lg in he.logs:
                if lg.stat().st_size:
                    _overwrite_in_place(lg, None)
        qt.log_action(archive, "hive_installed", hive=label, path=str(he.path))
    for a in files:
        p = Path(a.file)
        if p.is_file() and not p.is_symlink():
            os.unlink(p)
            qt.log_action(archive, "file_deleted", action_id=a.id, path=str(p))
            if a.kind == "delete_file":
                a.status = "verified"
        elif a.kind == "delete_file":
            a.status = "not_found"


def undo(archive: Path, password: bytes, root: Path | None = None, force: bool = False,
         skip_volume_check: bool = False) -> list[dict]:
    """Put back every hive, log and file the archive holds."""
    done = []
    with qt.open_archive(archive, password, formats=(FORMAT,)) as (z, m):
        root = Path(root or m["root"])
        check_volume(root, skip_volume_check)
        real_root = Path(os.path.realpath(root))
        for rel in [h["rel"] for h in m["hives"].values()] + \
                   [lg["rel"] for h in m["hives"].values() for lg in h["logs"]] + \
                   [f["rel"] for f in m["files"]]:
            real = Path(os.path.realpath(root / rel))
            if real != real_root and real_root not in real.parents:
                raise RemediationError(f"{rel} resolves outside the volume (junction?); not restoring")
        for label, h in m["hives"].items():
            dest = root / h["rel"]
            if not force and _sha256(dest) != h["sha256_after"]:
                raise RemediationError(f"{label} changed since remediation (Windows has booted?); "
                                       "use --force to restore the old hive anyway")
        tmp = Path(tempfile.mkdtemp(prefix="cgscan-undo-"))
        try:
            def extract(entry: str, want: str) -> Path:
                out = tmp / entry.replace("/", "_")
                with z.open(entry) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                if _sha256(out) != want:
                    raise RemediationError(f"archive entry {entry} failed verification")
                return out
            for label, h in m["hives"].items():
                _overwrite_in_place(root / h["rel"], extract(h["entry"], h["sha256_before"]))
                for lg in h["logs"]:
                    _overwrite_in_place(root / lg["rel"], extract(lg["entry"], lg["sha256"]))
                done.append({"restored": h["rel"]})
            for f in m["files"]:
                dest = root / f["rel"]
                if dest.exists() and not force:
                    done.append({"skipped": f["rel"], "reason": "exists"})
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(extract(f["entry"], f["sha256"]), dest)
                os.chmod(dest, f.get("mode", 0o644))
                done.append({"restored": f["rel"]})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    qt.log_action(archive, "undone", items=len(done))
    return done


# --- `cgscan.cli remediate ...` -----------------------------------------------------

def _print_plan(actions: list[Action]) -> None:
    if not actions:
        print("Nothing to remediate: no autorun points at a flagged file.")
        return
    for a in actions:
        where = (f"{a.hive}\\{a.key}" + (f" :: {a.value}" if a.value else "")) if a.hive and a.key else ""
        what = {"delete_value": "delete value", "set_value": f"set to {a.data!r}",
                "delete_task": f"delete task {a.task}", "delete_file": "delete file",
                "manual": "MANUAL"}[a.kind]
        print(f"  {a.id} [{a.status}] {what}  {where}")
        if a.file:
            print(f"        file: {a.file}")
        print(f"        why:  {a.reason}")


def _save_case_record(case: Path, started: str, root: Path, rep, actions, res) -> None:
    from cgscan.offline import volume_state
    case.mkdir(parents=True, exist_ok=True, mode=0o700)
    rec = {"kind": "remediation", "started": started, "finished": _now(), "root": str(root),
           "archive": res.archive if res else None, "completed": res is not None,
           "volume": volume_state(root), "hives": dict(rep.hives), "system": dict(rep.system),
           "actions": [a.to_dict() for a in actions]}
    out = case / f"remediate-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)


def _save_plan_record(case: Path, root: Path, drive: str, rep, actions, fingerprint: str, *,
                      include_suspicious: bool, exclusions: str) -> Path:
    """A dry run's plan, for the web UI to show and later apply by fingerprint.
    Kept in CASE/plans/, apart from the remediate-*.json records of real runs."""
    from cgscan.offline import volume_state
    d = case / "plans"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    rec = {"kind": "remediation-plan", "created": _now(), "root": str(root), "drive": drive,
           "include_suspicious": bool(include_suspicious), "exclusions": exclusions,
           "fingerprint": fingerprint, "volume": volume_state(root), "hibernated": hibernated(root),
           "hives": dict(rep.hives), "system": dict(rep.system),
           "actions": [a.to_dict() for a in actions]}
    out = d / f"plan-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.json"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)
    return out


def _fingerprint_arg(v: str) -> str:
    v = v.strip().lower()
    if v.startswith("sha256:"):
        v = v[7:]
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        import argparse
        raise argparse.ArgumentTypeError("expected a 64-character sha256 plan fingerprint")
    return v


def cli_main(argv: list[str]) -> int:
    import argparse
    import sys
    from cgscan.config import load_env
    from cgscan import autoruns as ar

    if argv and argv[0] in ("undo", "list"):
        ap = argparse.ArgumentParser(prog=f"cgscan remediate {argv[0]}")
        ap.add_argument("archive", type=Path)
        ap.add_argument("--root", type=Path, help="where the volume is mounted now")
        ap.add_argument("--force", action="store_true", help="restore even if hives changed since")
        ap.add_argument("--yes", action="store_true")
        ap.add_argument("--skip-volume-check", action="store_true",
                        help="don't refuse when the NTFS dirty flag can't be read")
        args = ap.parse_args(argv[1:])
        load_env()
        try:
            pw = qt.get_password(confirm=False)
            if argv[0] == "list":
                with qt.open_archive(args.archive, pw, formats=(FORMAT,)) as (_, m):
                    print(f"{args.archive}\n  created {m['created']} on {m['host']}, root {m['root']}")
                    for label, h in m["hives"].items():
                        print(f"  hive {label}: {h['rel']} (dirty={h['was_dirty']}, "
                              f"logs={len(h['logs'])})")
                    for f in m["files"]:
                        print(f"  file {f['rel']}")
                    _print_plan([Action(**a) for a in m["actions"]])
                for rec in qt.read_log(args.archive):
                    print(f"  log {rec['time']} {rec['action']}")
                return 0
            if not args.yes:
                ans = qt.confirm_on_tty("Restore the original hives and files? Type 'undo': ")
                if ans != "undo":
                    print("aborted", file=sys.stderr)
                    return 1
            for d in undo(args.archive, pw, args.root, args.force, args.skip_volume_check):
                print(f"  {d}")
            return 0
        except (qt.QuarantineError, RemediationError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2

    ap = argparse.ArgumentParser(prog="cgscan remediate",
                                 description="remove persistence for flagged files on an offline Windows volume")
    ap.add_argument("root", type=Path, help="root of the mounted Windows volume (read-write)")
    ap.add_argument("--drive", default="C:")
    ap.add_argument("--rules", type=Path, default=Path(__file__).parent.parent / "rules")
    ap.add_argument("--include-suspicious", action="store_true")
    ap.add_argument("--exclusions", choices=("linked", "all", "none"), default="linked",
                    help="Defender exclusions to remove: those covering a flagged file (default), all, none")
    ap.add_argument("--archive-dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--case", type=Path, metavar="DIR",
                    help="case folder: backups go to DIR/remediation and a JSON record is saved")
    ap.add_argument("--dry-run", action="store_true", help="show the plan; works on a read-only mount")
    ap.add_argument("--expect-plan", type=_fingerprint_arg, metavar="SHA256",
                    help="refuse unless the plan now has this fingerprint (from an earlier dry run)")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--skip-volume-check", action="store_true",
                    help="don't refuse when the NTFS dirty flag can't be read (you checked it yourself)")
    args = ap.parse_args(argv)
    if args.case is not None and args.archive_dir == DEFAULT_DIR:
        args.archive_dir = args.case / "remediation"
    started = _now()
    load_env()
    try:
        if not args.root.is_dir():
            raise RemediationError(f"not a directory: {args.root}")
        ar.require()
        if not args.dry_run:
            check_volume(args.root, args.skip_volume_check)
            require_hivex()
            qt.check_dest(args.archive_dir, args.root)
        root = args.root.resolve()
        from cgscan.cli import scan_files
        from cgscan.checks.allowlist_check import AllowlistCheck
        from cgscan.checks.yara_check import YaraCheck
        from cgscan.checks.hash_check import HashCheck
        from cgscan.checks.fuzzy_check import FuzzyCheck
        rep = ar.collect(root, args.drive)
        checks = [AllowlistCheck(), YaraCheck(args.rules), HashCheck(), FuzzyCheck()]
        results = scan_files(rep.targets(), checks, skip_network_if_allowlisted=True)
        ar.link(rep, results)
        actions = plan(rep, include_suspicious=args.include_suspicious, exclusions=args.exclusions)
        fp = plan_fingerprint(actions, include_suspicious=args.include_suspicious,
                              exclusions=args.exclusions)
        bad = [k for k, v in rep.hives.items() if v not in ("clean", "replayed", "missing")]
        print(f"Hives: " + ", ".join(f"{k} {v}" for k, v in rep.hives.items()))
        _print_plan(actions)
        print(f"Plan fingerprint: sha256:{fp}")
        if bad:
            print(f"warning: unreadable hives {bad}; plan may be incomplete", file=sys.stderr)
        if args.dry_run and args.case is not None:
            saved = _save_plan_record(args.case, root, args.drive, rep, actions, fp,
                                      include_suspicious=args.include_suspicious,
                                      exclusions=args.exclusions)
            print(f"Plan saved: {saved}")
        if args.expect_plan and not hmac.compare_digest(fp, args.expect_plan):
            raise RemediationError("the plan changed since it was reviewed (expected sha256:"
                                   f"{args.expect_plan}, now sha256:{fp}); nothing was changed. "
                                   "Check the plan again before applying")
        todo = [a for a in actions if a.kind != "manual"]
        if args.dry_run or not todo:
            return 0
        pw = qt.get_password(confirm=True)
        if not args.yes:
            ans = qt.confirm_on_tty(f"Apply {len(todo)} change(s) to {root}? Type 'remediate': ")
            if ans != "remediate":
                print("aborted", file=sys.stderr)
                return 1
        try:
            res = apply(root, rep, actions, pw, args.archive_dir, args.skip_volume_check)
        finally:
            if args.case is not None:
                _save_case_record(args.case, started, root, rep, actions,
                                  locals().get("res"))
        print()
        _print_plan(res.actions)
        print(f"\nBackup: {res.archive}\nUndo with: python -m cgscan.cli remediate undo {res.archive}")
        if args.json:
            print(json.dumps({"archive": res.archive, "hives": res.hives,
                              "actions": [a.to_dict() for a in res.actions]}, indent=2))
        failed = [a for a in res.actions if a.status in ("failed",)]
        return 2 if failed else 0
    except (qt.QuarantineError, RemediationError, RuntimeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
