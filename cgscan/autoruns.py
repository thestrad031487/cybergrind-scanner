"""Offline autoruns: what starts automatically on a Windows volume, read
from its registry hives, task files and Startup folders without booting it.

Roadmap step 3, pass A: read-only. Every entry is reported with the file it
launches resolved to a path on the mounted volume, so it can be linked to that
file's scan verdict (and to its quarantine item). Changing hives is pass B.

Sources:
* SOFTWARE (HKLM): Run/RunOnce/RunOnceEx/RunServices/Policies Run (+ WOW64),
  Winlogon Shell/Userinit, IFEO Debugger, AppInit_DLLs, Defender exclusions.
* SYSTEM: services and drivers set to start automatically, BootExecute.
* NTUSER.DAT per user (HKU): the same Run family, Windows Load/Run,
  Winlogon Shell.
* Windows/System32/Tasks/**: scheduled task XML (Exec and COM actions), plus
  tasks registered in the TaskCache with no XML file left on disk.
* Startup folders, all-users and per-user.

Hives are untrusted input. They're parsed in pure Python (regipy), every
key read is wrapped so one corrupt key can't stop the rest, and a hive that
wasn't cleanly closed gets its transaction logs replayed into a temp copy
(the volume itself is never written).
"""
from __future__ import annotations
import logging
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path, PureWindowsPath

logging.getLogger("regipy").setLevel(logging.CRITICAL)

TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"

RUN_SUBPATHS = [
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Microsoft\Windows\CurrentVersion\RunOnce\Setup",
    r"Microsoft\Windows\CurrentVersion\RunServices",
    r"Microsoft\Windows\CurrentVersion\RunServicesOnce",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce",
]

# Windows' own defaults. Anything else in these values is worth a look.
WINLOGON_DEFAULTS = {
    "shell": {"explorer.exe"},
    "userinit": {r"c:\windows\system32\userinit.exe,", r"c:\windows\system32\userinit.exe"},
}
BOOTEXECUTE_DEFAULT = {"autocheck autochk *"}

# Binaries that run other code: the interesting target is in the arguments.
LOLBINS = {"rundll32.exe", "regsvr32.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
           "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe", "conhost.exe",
           "forfiles.exe", "schtasks.exe", "bitsadmin.exe", "certutil.exe",
           "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe"}

# System binary names malware likes to reuse from somewhere else.
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
                "smss.exe", "explorer.exe", "rundll32.exe", "conhost.exe", "dllhost.exe",
                "taskhostw.exe", "spoolsv.exe", "wininit.exe", "lsm.exe", "ctfmon.exe",
                "searchindexer.exe", "runtimebroker.exe", "sihost.exe"}
SYSTEM_DIRS = {r"c:\windows\system32", r"c:\windows\syswow64", r"c:\windows"}

EXEC_EXTS = (".exe", ".dll", ".sys", ".com", ".scr", ".cpl", ".ocx", ".bat", ".cmd",
             ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".jar", ".lnk",
             ".drv", ".efi")

# Folders any user (or any process running as one) can write to.
USER_WRITABLE = ("c:\\users\\", "c:\\programdata\\", "c:\\windows\\temp\\",
                 "c:\\$recycle.bin\\", "c:\\perflogs\\")

BARE_PREFIX = "bare:"

# Flags that are rare on a clean install and common in malware persistence.
# Weak flags (user_writable_path, target_missing, lolbin:*, task_disabled,
# unexpanded_variable) are kept in JSON but don't make an entry noteworthy
# on their own: OneDrive, Teams and friends run from AppData.
STRONG_FLAGS = {"system_name_wrong_dir", "double_extension", "encoded_command",
                "url_in_arguments", "ifeo_debugger", "appinit_dlls", "nondefault_winlogon",
                "nondefault_bootexecute", "task_registry_only", "task_hidden",
                "task_sd_missing", "microsoft_task_user_path",
                "user_shell_override", "winlogon_notify", "script_in_startup"}
# Windows 11 hides dozens of its own tasks and leaves stale TaskCache entries
# behind after updates, so under \Microsoft\ these two are weak. Malware
# hiding there still shows up through task_sd_missing or
# microsoft_task_user_path.
WEAK_UNDER_MICROSOFT = {"task_hidden", "task_registry_only"}
SCRIPT_EXTS = (".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".hta", ".exe", ".scr")

_ENV_RE = re.compile(r"%([^%\s]+)%")
_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:\\[^\"'<>|,;\r\n]*?(?:\.[A-Za-z0-9]{1,4})(?=$|[\s\"',;])")


# --- data ------------------------------------------------------------------

@dataclass
class Target:
    win_path: str
    path: Path | None = None        # on the mounted volume, if it resolved
    exists: bool = False
    role: str = "image"            # image | argument | dll
    # From the Authenticode check: {"status", "signer", "how"}; None if the
    # target isn't a PE file or wasn't checked.
    signature: dict | None = None


@dataclass
class Entry:
    category: str                  # run_key | service | driver | task | startup | winlogon | ifeo | appinit | bootexecute
    location: str                  # HKLM\...\Run, Task:\Name, ...
    name: str
    command: str
    user: str | None = None
    targets: list[Target] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    detail: dict = field(default_factory=dict)
    verdict: str | None = None     # worst scan verdict among its targets
    quarantine_ids: list[str] = field(default_factory=list)
    # Where it lives, for remediation: {"hive": "SOFTWARE" | "SYSTEM" |
    # "NTUSER:<user>", "key": path inside the hive, "value": value name}
    # for registry entries; {"file": path on the volume} for tasks/startup.
    source: dict = field(default_factory=dict)

    @property
    def noteworthy(self) -> bool:
        if self.verdict not in (None, "Clean"):
            return True
        strong = STRONG_FLAGS.intersection(self.flags)
        if self.category == "task" and self.location.lower().startswith("task:\\microsoft\\"):
            strong -= WEAK_UNDER_MICROSOFT
        if strong:
            return True
        # A launcher in a user folder whose file is gone: often what's left
        # after something was cleaned (or quarantined) without its autorun.
        if "target_missing" in self.flags and "user_writable_path" in self.flags:
            return True
        # An unsigned program started from a folder the user can write to is
        # the classic dropper pattern; signed software rarely runs from there.
        return "unsigned_target" in self.flags and "user_writable_path" in self.flags

    def to_dict(self) -> dict:
        return {
            "noteworthy": self.noteworthy,
            "category": self.category, "location": self.location, "name": self.name,
            "command": self.command, "user": self.user,
            "targets": [{"win_path": t.win_path, "path": str(t.path) if t.path else None,
                         "exists": t.exists, "role": t.role,
                         **({"signature": dict(t.signature)} if t.signature else {})}
                        for t in self.targets],
            "flags": list(self.flags), "verdict": self.verdict,
            "quarantine_ids": list(self.quarantine_ids), **({"detail": self.detail} if self.detail else {}),
            "source": dict(self.source),
        }


@dataclass
class AutorunsReport:
    entries: list[Entry] = field(default_factory=list)
    defender_exclusions: list[dict] = field(default_factory=list)
    hives: dict[str, str] = field(default_factory=dict)   # name -> clean | replayed | dirty_no_logs | ...
    hive_files: dict[str, str] = field(default_factory=dict)  # name -> path on the volume
    system: dict = field(default_factory=dict)   # computer name, Windows edition/build
    errors: list[str] = field(default_factory=list)

    def targets(self) -> list[Path]:
        """Unique existing target files, for --autoruns-only scanning."""
        seen, out = set(), []
        for e in self.entries:
            for t in e.targets:
                if t.exists and t.path is not None and t.path not in seen:
                    seen.add(t.path)
                    out.append(t.path)
        return out

    def to_dict(self) -> dict:
        noteworthy = [e for e in self.entries if e.noteworthy]
        return {
            "hives": dict(self.hives),
            "system": dict(self.system),
            "summary": {"entries": len(self.entries), "noteworthy": len(noteworthy),
                        "linked_to_flagged": sum(1 for e in self.entries
                                                 if e.verdict not in (None, "Clean")),
                        "defender_exclusions": len(self.defender_exclusions)},
            "entries": [e.to_dict() for e in self.entries],
            "defender_exclusions": list(self.defender_exclusions),
            "errors": list(self.errors),
        }


# --- case-insensitive paths on the volume ----------------------------------

@lru_cache(maxsize=4096)
def _listing(d: str) -> dict[str, str]:
    try:
        return {n.lower(): n for n in os.listdir(d)}
    except OSError:
        return {}


def ci_path(root: Path, *parts: str) -> Path | None:
    """root/parts matched case-insensitively, like Windows does. Never
    follows a link out of the volume: links are refused part by part."""
    cur = Path(root)
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        real = _listing(str(cur)).get(part.lower())
        if real is None:
            return None
        cur = cur / real
        if cur.is_symlink():
            return None
    return cur


def win_to_volume(root: Path, win_path: str, drive: str = "C:") -> Path | None:
    """C:\\Users\\x.exe -> <root>/Users/x.exe if it exists on this volume."""
    p = PureWindowsPath(win_path)
    if p.drive.upper() != drive.upper():
        return None
    return ci_path(root, *p.parts[1:])


# --- command lines ---------------------------------------------------------

def base_env(drive: str = "C:") -> dict[str, str]:
    d = drive.upper()
    return {
        "systemroot": rf"{d}\Windows", "windir": rf"{d}\Windows", "systemdrive": d,
        "programfiles": rf"{d}\Program Files", "programw6432": rf"{d}\Program Files",
        "programfiles(x86)": rf"{d}\Program Files (x86)",
        "commonprogramfiles": rf"{d}\Program Files\Common Files",
        "commonprogramfiles(x86)": rf"{d}\Program Files (x86)\Common Files",
        "programdata": rf"{d}\ProgramData", "allusersprofile": rf"{d}\ProgramData",
        "public": rf"{d}\Users\Public",
    }


def user_env(user: str, drive: str = "C:") -> dict[str, str]:
    d = drive.upper()
    prof = rf"{d}\Users\{user}"
    env = base_env(drive)
    env.update({"userprofile": prof, "homedrive": d, "homepath": rf"\Users\{user}",
                "appdata": rf"{prof}\AppData\Roaming", "localappdata": rf"{prof}\AppData\Local",
                "temp": rf"{prof}\AppData\Local\Temp", "tmp": rf"{prof}\AppData\Local\Temp",
                "username": user})
    return env


def expand(cmd: str, env: dict[str, str]) -> str:
    return _ENV_RE.sub(lambda m: env.get(m.group(1).lower(), m.group(0)), cmd)


def normalise(cmd: str, drive: str = "C:") -> str:
    """Kernel/NT path spellings to plain Win32 ones."""
    c = cmd.strip()
    low = c.lower()
    if low.startswith("\\??\\"):
        c = c[4:]
    elif low.startswith("\\systemroot\\"):
        c = rf"{drive}\Windows" + c[11:]
    elif low.startswith(("system32\\", "syswow64\\")):
        c = rf"{drive}\Windows\{c}"
    return c


def split_image(cmd: str) -> tuple[str, str]:
    """(image, rest). Handles quoted paths and unquoted ones with spaces
    (C:\\Program Files\\x\\y.exe /arg) the way CreateProcess guesses them."""
    c = cmd.strip()
    if c.startswith('"'):
        end = c.find('"', 1)
        if end == -1:
            return c[1:], ""
        return c[1:end], c[end + 1:].strip()
    first = c.split(None, 1)
    if first and "\\" not in first[0]:
        # Bare command (mshta, rundll32, powershell): image is the first token.
        return first[0], first[1] if len(first) > 1 else ""
    low = c.lower()
    # Unquoted path with spaces: first executable extension followed by
    # end/space/comma wins, like CreateProcess's guess.
    best = None
    for ext in EXEC_EXTS:
        i = 0
        while (i := low.find(ext, i)) != -1:
            j = i + len(ext)
            if j == len(c) or c[j] in " \t,":
                if best is None or j < best:
                    best = j
                break
            i = j
    if best is not None:
        return c[:best], c[best:].lstrip(" \t").strip()
    parts = c.split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")


def command_targets(cmd: str, env: dict[str, str], drive: str = "C:") -> tuple[list[tuple[str, str]], list[str]]:
    """[(win_path, role)], flags. role is image or argument."""
    flags = []
    c = normalise(expand(cmd, env), drive)
    if _ENV_RE.search(c):
        flags.append("unexpanded_variable")
    image, rest = split_image(c)
    image = image.strip().strip('"')
    if not image or _ENV_RE.search(image):
        return [], flags
    if not PureWindowsPath(image).drive:
        name = image if "." in PureWindowsPath(image).name else image + ".exe"
        if "\\" in name:
            image = rf"{drive}\{name.lstrip(chr(92))}"
        else:
            # Bare name: the loader's search order. resolve_bare() picks the
            # one that exists once we know the volume.
            image = BARE_PREFIX + name
    out = [(image, "image")]
    base = PureWindowsPath(image.removeprefix(BARE_PREFIX)).name.lower()
    if base in LOLBINS:
        flags.append(f"lolbin:{base}")
        low = rest.lower()
        if base in ("powershell.exe", "pwsh.exe") and re.search(r"(^|\s)-(e|en|enc|enco|encod|encode|encodedcommand)\b", low):
            flags.append("encoded_command")
        if "http://" in low or "https://" in low:
            flags.append("url_in_arguments")
        for m in _DRIVE_PATH_RE.finditer(rest):
            out.append((m.group(0).rstrip(" ."), "argument"))
        for q in re.findall(r'"([^"]+)"', rest):
            if PureWindowsPath(q).drive and q not in [o[0] for o in out]:
                out.append((q, "argument"))
    return out, flags


def path_flags(win_path: str) -> list[str]:
    p = PureWindowsPath(win_path)
    low = str(p).lower()
    flags = []
    if p.name.lower() in SYSTEM_NAMES and str(p.parent).lower() not in SYSTEM_DIRS:
        flags.append("system_name_wrong_dir")
    if low.startswith(USER_WRITABLE) or "\\appdata\\" in low or "\\temp\\" in low:
        flags.append("user_writable_path")
    if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|scr|com|bat|cmd|js|vbs)$", low):
        flags.append("double_extension")
    return flags


# --- hives -----------------------------------------------------------------

class Hives:
    """Opens hives off the volume, replaying transaction logs into a temp
    dir when a hive is dirty. Close it to delete the temp copies."""

    def __init__(self):
        self._tmp: str | None = None
        self.status: dict[str, str] = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
            self._tmp = None

    def open(self, label: str, path: Path | None):
        from regipy.registry import RegistryHive
        if path is None:
            self.status[label] = "missing"
            return None
        try:
            hive = RegistryHive(str(path))
        except Exception as e:
            self.status[label] = f"unreadable: {e}"
            return None
        h = hive.header
        if h.primary_sequence_num == h.secondary_sequence_num:
            self.status[label] = "clean"
            return hive
        # Empty logs are normal (Windows truncates one after a flush) and
        # make regipy fail, so leave them out.
        logs = [l for l in (ci_path(path.parent, path.name + ".LOG1"),
                            ci_path(path.parent, path.name + ".LOG2"))
                if l is not None and l.is_file() and l.stat().st_size > 0]
        if not logs:
            self.status[label] = "dirty_no_logs"
            return hive
        from regipy.recovery import apply_transaction_logs
        if self._tmp is None:
            self._tmp = tempfile.mkdtemp(prefix="cgscan-hives-")
        out = os.path.join(self._tmp, re.sub(r"[^A-Za-z0-9_.-]", "_", label))
        attempts = [(logs[0], logs[1])] if len(logs) == 2 else []
        attempts += [(l, None) for l in logs]
        last_err = None
        for primary, secondary in attempts:
            try:
                restored, _ = apply_transaction_logs(
                    str(path), str(primary),
                    secondary_log_path=str(secondary) if secondary else None,
                    restored_hive_path=out)
                replayed = RegistryHive(restored)
            except Exception as e:
                last_err = e
                continue
            self.status[label] = "replayed"
            return replayed
        self.status[label] = f"dirty_replay_failed: {last_err}"
        return hive


def _key(hive, path: str):
    try:
        return hive.get_key("\\" + path.lstrip("\\"))
    except Exception:
        return None


def _values(key) -> list[tuple[str, object]]:
    out = []
    try:
        for v in key.iter_values():
            out.append((v.name, v.value))
    except Exception:
        pass
    return out


def _value(key, name: str):
    try:
        return key.get_value(name)
    except Exception:
        return None


def _subkeys(key) -> list:
    try:
        return list(key.iter_subkeys())
    except Exception:
        return []


def _filetime(key) -> str | None:
    try:
        ft = int(key.header.last_modified)
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
                ).isoformat(timespec="seconds")
    except Exception:
        return None


def _as_str(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return " ".join(str(x) for x in v if x)
    if isinstance(v, bytes):
        try:
            return v.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            return v.hex()
    return str(v)


# --- collectors ------------------------------------------------------------

class Collector:
    def __init__(self, root: Path, drive: str = "C:"):
        self.root = Path(root)
        self.drive = drive
        self.rep = AutorunsReport()
        self._task_sd: dict[str, bool] = {}

    def add(self, category, location, name, command, env, *, user=None, detail=None,
            extra_flags=(), dll: str | None = None, source: dict | None = None):
        cmd = _as_str(command)
        e = Entry(category, location, name, cmd, user=user, detail=detail or {},
                  source=source or {})
        e.flags.extend(extra_flags)
        if cmd.strip():
            targets, flags = command_targets(cmd, env, self.drive)
            e.flags.extend(flags)
            for wp, role in targets:
                self._target(e, wp, role)
        if dll:
            d = normalise(expand(dll, env), self.drive)
            self._target(e, d, "dll")
        self.rep.entries.append(e)
        return e

    def _target(self, e: Entry, win_path: str, role: str):
        if win_path.startswith(BARE_PREFIX):
            win_path = self.resolve_bare(win_path[len(BARE_PREFIX):])
        vol = win_to_volume(self.root, win_path, self.drive)
        t = Target(win_path, vol, bool(vol and vol.is_file()), role)
        e.targets.append(t)
        for f in path_flags(win_path):
            if f not in e.flags:
                e.flags.append(f)
        if role in ("image", "dll") and not t.exists and PureWindowsPath(win_path).drive.upper() == self.drive.upper():
            if "target_missing" not in e.flags:
                e.flags.append("target_missing")

    def resolve_bare(self, name: str) -> str:
        d = self.drive
        for folder in (rf"{d}\Windows\System32", rf"{d}\Windows", rf"{d}\Windows\SysWOW64"):
            cand = rf"{folder}\{name}"
            vol = win_to_volume(self.root, cand, d)
            if vol is not None and vol.is_file():
                return cand
        return rf"{d}\Windows\System32\{name}"

    # HKLM\SOFTWARE and HKU\<user>
    def run_keys(self, hive, prefix: str, base: str, env, user=None, label="SOFTWARE"):
        for sub in RUN_SUBPATHS:
            k = _key(hive, base + sub)
            if k is None:
                continue
            loc = f"{prefix}\\{sub}"
            for name, val in _values(k):
                cmd = _as_str(val)
                if not cmd.strip():
                    continue
                self.add("run_key", loc, name or "(default)", cmd, env, user=user,
                         detail={"key_modified": _filetime(k)},
                         source={"hive": label, "key": base + sub, "value": name or ""})
            if sub.endswith("RunOnceEx"):
                for sk in _subkeys(k):
                    for name, val in _values(sk):
                        self.add("run_key", f"{loc}\\{sk.name}", name or "(default)", val, env,
                                 user=user, source={"hive": label, "key": f"{base}{sub}\\{sk.name}",
                                                    "value": name or ""})

    def software(self, hive):
        env = base_env(self.drive)
        cv = _key(hive, r"Microsoft\Windows NT\CurrentVersion")
        if cv is not None:
            info = {n: _value(cv, n) for n in ("ProductName", "DisplayVersion", "CurrentBuild",
                                               "UBR", "EditionID", "InstallDate", "RegisteredOwner")}
            build = str(info.get("CurrentBuild") or "")
            name = _as_str(info.get("ProductName"))
            # Windows 11 still says "Windows 10" in ProductName; the build tells.
            if build.isdigit() and int(build) >= 22000:
                name = name.replace("Windows 10", "Windows 11")
            inst = info.get("InstallDate")
            self.rep.system.update({
                "windows": name or None, "version": _as_str(info.get("DisplayVersion")) or None,
                "build": f"{build}.{info['UBR']}" if build and isinstance(info.get("UBR"), int) else build or None,
                "edition": _as_str(info.get("EditionID")) or None,
                "registered_owner": _as_str(info.get("RegisteredOwner")) or None,
                "installed": datetime.fromtimestamp(inst, timezone.utc).isoformat(timespec="seconds")
                             if isinstance(inst, int) and inst > 0 else None,
            })
        self.run_keys(hive, "HKLM\\SOFTWARE", "", env)
        wl = _key(hive, r"Microsoft\Windows NT\CurrentVersion\Winlogon")
        if wl is not None:
            for name in ("Shell", "Userinit", "Taskman", "AppSetup"):
                v = _as_str(_value(wl, name)).strip()
                if not v:
                    continue
                default = v.lower() in WINLOGON_DEFAULTS.get(name.lower(), set())
                self.add("winlogon", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                         name, v.rstrip(","), env, extra_flags=() if default else ["nondefault_winlogon"],
                         source={"hive": "SOFTWARE", "value": name,
                                 "key": r"Microsoft\Windows NT\CurrentVersion\Winlogon"})
        notify = _key(hive, r"Microsoft\Windows NT\CurrentVersion\Winlogon\Notify")
        for sk in _subkeys(notify) if notify is not None else []:
            dll = _as_str(_value(sk, "DllName"))
            if dll:
                self.add("winlogon", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
                         sk.name, "", env, dll=dll, extra_flags=["winlogon_notify"])
        for base in ("", "Wow6432Node\\"):
            ifeo = _key(hive, base + r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
            for sk in _subkeys(ifeo) if ifeo is not None else []:
                dbg = _as_str(_value(sk, "Debugger"))
                if dbg.strip():
                    self.add("ifeo", f"HKLM\\SOFTWARE\\{base}...\\Image File Execution Options\\{sk.name}",
                             "Debugger", dbg, env, extra_flags=["ifeo_debugger"],
                             source={"hive": "SOFTWARE", "value": "Debugger",
                                     "key": base + r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options" + "\\" + sk.name})
            win = _key(hive, base + r"Microsoft\Windows NT\CurrentVersion\Windows")
            if win is not None:
                dlls = _as_str(_value(win, "AppInit_DLLs")).strip()
                if dlls:
                    for dll in re.split(r"[ ,]+", dlls):
                        if dll:
                            self.add("appinit", f"HKLM\\SOFTWARE\\{base}...\\Windows", "AppInit_DLLs",
                                     "", env, dll=dll,
                                     extra_flags=["appinit_dlls"] + (
                                         [] if str(_value(win, "LoadAppInit_DLLs")) == "1"
                                         else ["appinit_not_loaded"]))
        for base, src in ((r"Microsoft\Windows Defender\Exclusions", "defender"),
                          (r"Policies\Microsoft\Windows Defender\Exclusions", "policy")):
            for kind in ("Paths", "Processes", "Extensions", "IpAddresses"):
                k = _key(hive, f"{base}\\{kind}")
                if k is None:
                    continue
                for name, _ in _values(k):
                    if name:
                        self.rep.defender_exclusions.append(
                            {"type": kind.lower(), "value": name, "source": src,
                             "key_modified": _filetime(k), "hive": "SOFTWARE",
                             "key": f"{base}\\{kind}"})

    def system(self, hive):
        env = base_env(self.drive)
        sel = _key(hive, "Select")
        cur = _value(sel, "Current") if sel is not None else None
        cs = f"ControlSet{int(cur):03d}" if isinstance(cur, int) else "ControlSet001"
        cn = _key(hive, cs + r"\Control\ComputerName\ComputerName")
        if cn is not None and _value(cn, "ComputerName"):
            self.rep.system["computer_name"] = _as_str(_value(cn, "ComputerName"))
        sm = _key(hive, cs + r"\Control\Session Manager")
        if sm is not None:
            be = _value(sm, "BootExecute")
            items = be if isinstance(be, list) else [_as_str(be)]
            for item in items:
                item = (item or "").strip()
                if item and item.lower() not in BOOTEXECUTE_DEFAULT:
                    # autocheck/autochk entries name native images in System32.
                    self.add("bootexecute", rf"HKLM\SYSTEM\{cs}\Control\Session Manager",
                             "BootExecute", item, env, extra_flags=["nondefault_bootexecute"])
        svcs = _key(hive, cs + r"\Services")
        for sk in _subkeys(svcs) if svcs is not None else []:
            start = _value(sk, "Start")
            stype = _value(sk, "Type")
            image = _as_str(_value(sk, "ImagePath"))
            if not isinstance(start, int) or start > 2 or not image.strip():
                continue
            is_driver = isinstance(stype, int) and stype in (1, 2, 8)
            params = _key(hive, f"{cs}\\Services\\{sk.name}\\Parameters")
            dll = _as_str(_value(params, "ServiceDll")) if params is not None else ""
            self.add("driver" if is_driver else "service", rf"HKLM\SYSTEM\{cs}\Services\{sk.name}",
                     sk.name, image, env, dll=dll or None,
                     source={"hive": "SYSTEM", "key": f"{cs}\\Services\\{sk.name}", "value": "Start"},
                     detail={"start": {0: "boot", 1: "system", 2: "auto"}[start],
                             "type": stype, "display_name": _as_str(_value(sk, "DisplayName")) or None,
                             "account": _as_str(_value(sk, "ObjectName")) or None,
                             "key_modified": _filetime(sk)})

    def ntuser(self, hive, user: str):
        env = user_env(user, self.drive)
        prefix = f"HKU\\{user}\\Software"
        self.run_keys(hive, prefix, "Software\\", env, user=user, label=f"NTUSER:{user}")
        w = _key(hive, r"Software\Microsoft\Windows NT\CurrentVersion\Windows")
        if w is not None:
            for name in ("Load", "Run"):
                v = _as_str(_value(w, name)).strip()
                if v:
                    self.add("run_key", prefix + r"\Microsoft\Windows NT\CurrentVersion\Windows",
                             name, v, env, user=user,
                             source={"hive": f"NTUSER:{user}", "value": name,
                                     "key": r"Software\Microsoft\Windows NT\CurrentVersion\Windows"})
        wl = _key(hive, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
        if wl is not None:
            v = _as_str(_value(wl, "Shell")).strip()
            if v:
                self.add("winlogon", prefix + r"\Microsoft\Windows NT\CurrentVersion\Winlogon",
                         "Shell", v, env, user=user, extra_flags=["user_shell_override"],
                         source={"hive": f"NTUSER:{user}", "value": "Shell",
                                 "key": r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"})

    def tasks(self, software_hive=None):
        from defusedxml import ElementTree as ET
        tdir = ci_path(self.root, "Windows", "System32", "Tasks")
        env = base_env(self.drive)
        on_disk: set[str] = set()
        tree = None
        registered: dict[str, bool] = {}   # lowercase path -> has SD value
        if software_hive is not None:
            tree = _key(software_hive, r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree")
            registered = {rel.lower(): has_sd for rel, has_sd in _task_tree(tree, "")}
        self._task_sd = registered
        if tdir is not None:
            for dirpath, dirnames, filenames in os.walk(tdir, followlinks=False):
                for fn in filenames:
                    p = Path(dirpath) / fn
                    rel = "\\" + "\\".join(p.relative_to(tdir).parts)
                    on_disk.add(rel.lower())
                    try:
                        if p.is_symlink() or p.stat().st_size > 4 * 1024 * 1024:
                            continue
                        root = ET.parse(str(p), forbid_dtd=True).getroot()
                    except Exception as e:
                        self.rep.errors.append(f"task {rel}: {type(e).__name__}: {e}")
                        continue
                    self._task(root, rel, env, p)
        # Tasks the scheduler knows about whose XML is gone: a known hiding
        # trick. Only meaningful when the Tasks folder itself is there.
        if tree is not None and tdir is not None:
            for rel, has_sd in _task_tree(tree, ""):
                if rel.lower() not in on_disk:
                    flags = ["task_registry_only"] + ([] if has_sd else ["task_sd_missing"])
                    self.rep.entries.append(Entry("task", f"Task:{rel}", rel.rsplit("\\", 1)[-1],
                                                  "", flags=flags, source={"task": rel, "file": None}))

    def _task(self, root, rel: str, env, xml_path: Path | None = None):
        ns = TASK_NS if root.tag.startswith(TASK_NS) else ""

        def find(el, path):
            return el.find("/".join(ns + p for p in path.split("/"))) if el is not None else None

        def text(el, path):
            x = find(el, path)
            return (x.text or "").strip() if x is not None and x.text else ""

        settings_enabled = text(root, "Settings/Enabled").lower() != "false"
        hidden = text(root, "Settings/Hidden").lower() == "true"
        user = text(root, "Principals/Principal/UserId") or text(root, "Principals/Principal/GroupId")
        run_level = text(root, "Principals/Principal/RunLevel")
        triggers = []
        trig = find(root, "Triggers")
        if trig is not None:
            triggers = [t.tag.replace(ns, "") for t in list(trig)]
        detail = {"enabled": settings_enabled, "hidden": hidden, "principal": user or None,
                  "run_level": run_level or None, "triggers": triggers,
                  "author": text(root, "RegistrationInfo/Author") or None}
        flags = []
        if hidden:
            flags.append("task_hidden")
        # Registered without a security descriptor: invisible to schtasks and
        # Task Scheduler, though it still runs ("Tarrask").
        if self._task_sd.get(rel.lower()) is False:
            flags.append("task_sd_missing")
        if not settings_enabled:
            flags.append("task_disabled")
        actions = find(root, "Actions")
        for act in list(actions) if actions is not None else []:
            tag = act.tag.replace(ns, "")
            if tag == "Exec":
                cmd = text(act, "Command")
                args = text(act, "Arguments")
                quoted = f'"{cmd}"' if " " in cmd and not cmd.startswith('"') else cmd
                e = self.add("task", f"Task:{rel}", rel.rsplit("\\", 1)[-1],
                             (quoted + " " + args).strip(), env, detail=dict(detail),
                             extra_flags=flags,
                             source={"task": rel, "file": str(xml_path) if xml_path else None})
                # A "Microsoft" task that launches something from a user folder
                # is dressing up as part of Windows.
                if (rel.lower().startswith("\\microsoft\\") and e.targets
                        and e.targets[0].role == "image"
                        and "user_writable_path" in path_flags(e.targets[0].win_path)):
                    e.flags.append("microsoft_task_user_path")
            elif tag == "ComHandler":
                clsid = text(act, "ClassId")
                self.add("task", f"Task:{rel}", rel.rsplit("\\", 1)[-1], "", env,
                         detail={**detail, "com_clsid": clsid}, extra_flags=flags + ["com_handler"],
                         source={"task": rel, "file": str(xml_path) if xml_path else None})

    def startup_folders(self, users: list[str]):
        folders = [(None, ("ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"))]
        folders += [(u, ("Users", u, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu",
                         "Programs", "Startup")) for u in users]
        for user, parts in folders:
            d = ci_path(self.root, *parts)
            if d is None or not d.is_dir():
                continue
            env = user_env(user, self.drive) if user else base_env(self.drive)
            win_dir = str(PureWindowsPath(self.drive + "\\", *parts))
            for p in sorted(d.iterdir()):
                if p.name.lower() == "desktop.ini" or not p.is_file() or p.is_symlink():
                    continue
                win_file = f"{win_dir}\\{p.name}"
                if p.suffix.lower() == ".lnk":
                    target, args = read_lnk(p)
                    cmd = (f'"{target}" {args}'.strip() if target else "")
                    e = self.add("startup", win_dir, p.name, cmd, env, user=user,
                                 detail={"lnk": win_file},
                                 extra_flags=[] if target else ["lnk_unparsed"],
                                 source={"file": str(p)})
                    self._target(e, win_file, "lnk")
                else:
                    flags = ["script_in_startup"] if p.suffix.lower() in SCRIPT_EXTS else []
                    self.add("startup", win_dir, p.name, f'"{win_file}"', env, user=user,
                             extra_flags=flags, source={"file": str(p)})


def _task_tree(key, prefix: str, depth: int = 0):
    """(task path, has SD value) for every registered task under Tree."""
    if key is None or depth > 16:
        return
    for sk in _subkeys(key):
        path = f"{prefix}\\{sk.name}"
        if _value(sk, "Id") is not None:
            yield path, _value(sk, "SD") is not None
        yield from _task_tree(sk, path, depth + 1)


def read_lnk(p: Path) -> tuple[str | None, str]:
    """(target, arguments) from a .lnk, or (None, '') if it can't be read.
    LnkParse3 is optional."""
    try:
        import LnkParse3
    except ImportError:
        return None, ""
    try:
        if p.stat().st_size > 1024 * 1024:
            return None, ""
        with open(p, "rb") as f:
            info = LnkParse3.lnk_file(f).get_json()
    except Exception:
        return None, ""
    li = info.get("link_info") or {}
    data = info.get("data") or {}
    target = li.get("local_base_path") or li.get("common_path_suffix") or data.get("relative_path")
    return target, data.get("command_line_arguments") or ""


def users_with_hives(root: Path) -> list[tuple[str, Path]]:
    users_dir = ci_path(root, "Users")
    out = []
    if users_dir is None:
        return out
    for d in sorted(users_dir.iterdir()):
        if d.is_symlink() or not d.is_dir():
            continue
        h = ci_path(d, "NTUSER.DAT")
        if h is not None and h.is_file():
            out.append((d.name, h))
    return out


def collect(root: Path, drive: str = "C:") -> AutorunsReport:
    """Everything that autostarts on the volume mounted at root."""
    c = Collector(root, drive)
    with Hives() as hv:
        cfg = ("Windows", "System32", "config")
        sw_path, sy_path = ci_path(root, *cfg, "SOFTWARE"), ci_path(root, *cfg, "SYSTEM")
        sw = hv.open("SOFTWARE", sw_path)
        sy = hv.open("SYSTEM", sy_path)
        for label, hp in (("SOFTWARE", sw_path), ("SYSTEM", sy_path)):
            if hp is not None:
                c.rep.hive_files[label] = str(hp)
        for label, fn, hive in (("SOFTWARE", c.software, sw), ("SYSTEM", c.system, sy)):
            if hive is not None:
                try:
                    fn(hive)
                except Exception as e:
                    c.rep.errors.append(f"{label}: {type(e).__name__}: {e}")
        users = users_with_hives(root)
        for user, path in users:
            c.rep.hive_files[f"NTUSER:{user}"] = str(path)
            hive = hv.open(f"NTUSER:{user}", path)
            if hive is not None:
                try:
                    c.ntuser(hive, user)
                except Exception as e:
                    c.rep.errors.append(f"NTUSER:{user}: {type(e).__name__}: {e}")
        try:
            c.tasks(sw)
        except Exception as e:
            c.rep.errors.append(f"tasks: {type(e).__name__}: {e}")
        try:
            c.startup_folders([u for u, _ in users] or _profile_dirs(root))
        except Exception as e:
            c.rep.errors.append(f"startup: {type(e).__name__}: {e}")
        c.rep.hives = dict(hv.status)
    for name, status in c.rep.hives.items():
        if status not in ("clean", "replayed", "missing"):
            c.rep.errors.append(f"hive {name}: {status}")
    return c.rep


def _profile_dirs(root: Path) -> list[str]:
    d = ci_path(root, "Users")
    return [p.name for p in d.iterdir() if p.is_dir() and not p.is_symlink()] if d else []


def require() -> None:
    """Fail early (before a long scan) if a parser is missing."""
    missing = []
    for mod in ("regipy", "defusedxml"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        raise RuntimeError("--autoruns needs " + ", ".join(missing) +
                           " (.venv/bin/pip install -r requirements.txt)")


def signature_label(sig: dict) -> str:
    """One line for a target's signature, for the terminal and the report."""
    st, who = sig.get("status"), sig.get("signer") or "?"
    return {"microsoft": f"signed by {who}",
            "other": f"signed by {who}, not a trusted publisher",
            "unsigned": "unsigned",
            "mismatch": f"signature by {who} doesn't match the file",
            "fake": f"fake Microsoft signature ({who})",
            "unverified": "signature could not be checked"}.get(st, st or "?")


def annotate_signatures(rep: AutorunsReport, describe) -> None:
    """Record who signed each existing target. `describe(path)` returns the
    summary dict (see SignatureCheck.describe) or None for non-PE files. An
    entry with an unsigned PE target gets the weak flag `unsigned_target`."""
    cache: dict[Path, dict | None] = {}
    for e in rep.entries:
        unsigned = False
        for t in e.targets:
            if not t.exists or t.path is None:
                continue
            if t.path not in cache:
                try:
                    cache[t.path] = describe(t.path)
                except OSError:
                    cache[t.path] = None
            t.signature = cache[t.path]
            if t.signature and t.signature.get("status") in ("unsigned", "unverified"):
                unsigned = True
        if unsigned and "unsigned_target" not in e.flags:
            e.flags.append("unsigned_target")


def link(rep: AutorunsReport, results, quarantine_items: list[dict] | None = None) -> None:
    """Attach each target file's scan verdict (and quarantine id) to its entry."""
    by_path = {}
    for r in results:
        try:
            by_path[str(Path(r.path).resolve())] = r
        except OSError:
            by_path[str(r.path)] = r
    q_by_path = {}
    for item in quarantine_items or []:
        q_by_path[str(Path(item["path"]).resolve())] = item["id"]
    order = ["Clean", "Pup", "Suspicious", "Malware"]
    for e in rep.entries:
        worst = None
        for t in e.targets:
            if t.path is None:
                continue
            key = str(t.path.resolve())
            r = by_path.get(key)
            if r is not None:
                v = r.verdict.label()
                if worst is None or order.index(v) > order.index(worst):
                    worst = v
            qid = q_by_path.get(key)
            if qid and qid not in e.quarantine_ids:
                e.quarantine_ids.append(qid)
        e.verdict = worst
