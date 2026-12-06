"""Background jobs for the web UI: run the real CLI, never a shortcut.

Every action the UI offers (scan, report, remediate, quarantine remove,
undo) becomes a child process running `python -m cgscan.cli ...`, so it goes
through exactly the checks the command line does. This module only starts,
tracks and logs those processes.

* Commands are argument lists built here from checked paths and fixed
  choices. Nothing from a form is ever parsed by a shell or passed as a
  free-form option.
* The child runs in its own session with stdin closed and no controlling
  terminal, so the CLI's /dev/tty prompts fail fast instead of hanging on the
  terminal `serve` was started from. The UI collects the confirmation itself
  and passes --yes; the archive password goes in the child's environment and
  is never written to the job record, the log or the command line.
* One job per Windows volume at a time, enforced in-process and with an
  flock'd lock file, so two `serve` instances can't overlap either.
* Output and a JSON record per job go to CASE/jobs/ (0600). If `serve` dies
  while a job runs, the job carries on; the next start marks the record
  "orphaned" instead of leaving it "running" forever.
"""
from __future__ import annotations
import fcntl
import hashlib
import json
import os
import secrets
import signal
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CLI = [sys.executable, "-m", "cgscan.cli"]
REPO = Path(__file__).resolve().parent.parent
SECRET_ENV = ("CGSCAN_QUARANTINE_PASS",)
WRITES = {"remediate", "quarantine_remove", "remediate_undo"}

# Jobs a Runner in this process still owns (running or being finalised).
# list_jobs must never call these orphaned: their child may already have
# exited while the runner thread is still writing the final record.
_ACTIVE: set[str] = set()
_ACTIVE_LOCK = threading.Lock()


class JobError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Job:
    id: str
    kind: str
    case: str                       # case folder (absolute)
    argv: list[str]                 # after the CLI prefix
    volume: str | None = None       # realpath of the Windows volume, if any
    state: str = "queued"           # queued | running | done | failed | cancelled | orphaned
    exit_code: int | None = None
    pid: int | None = None
    created: str = field(default_factory=_now)
    started: str | None = None
    finished: str | None = None
    error: str | None = None

    @property
    def writes(self) -> bool:
        return self.kind in WRITES

    def record(self) -> dict:
        return asdict(self) | {"writes": self.writes}


def jobs_dir(case: Path) -> Path:
    return Path(case) / "jobs"


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def _pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# --- building commands -----------------------------------------------------------
# Every builder takes paths the web layer has already resolved inside the
# case root or the mounted volume; they re-check what they can and only ever
# emit fixed flags.

def _abs_dir(p: Path, what: str) -> Path:
    p = Path(p)
    if not p.is_absolute() or not p.is_dir():
        raise JobError(f"{what} must be an existing absolute folder: {p}")
    return p


def _archive_in(case: Path, archive: Path, sub: str) -> Path:
    real = Path(os.path.realpath(archive))
    base = Path(os.path.realpath(Path(case) / sub))
    if base not in real.parents or not real.is_file() or real.suffix != ".zip":
        raise JobError(f"archive must be a .zip inside {sub}/ of this case")
    return real


def build_scan(case: Path, volume: Path, *, autoruns_only: bool = True, quarantine: bool = False,
               allow_rw: bool = False, drive: str = "C:") -> tuple[str, list[str], Path]:
    vol = _abs_dir(volume, "volume")
    if not (len(drive) == 2 and drive[0].isalpha() and drive[1] == ":"):
        raise JobError("drive must look like C:")
    argv = [str(vol), "--windows", "--case", str(case), "--drive", drive.upper(),
            "--autoruns-only" if autoruns_only else "--autoruns"]
    if quarantine:
        argv.append("--quarantine")
    if allow_rw:
        argv.append("--allow-rw")
    return "scan", argv, vol


def build_report(case: Path) -> tuple[str, list[str], None]:
    return "report", ["report", str(case)], None


def _fingerprint(v: str | None) -> str:
    v = (v or "").strip().lower()
    if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise JobError("a plan fingerprint is 64 hex characters")
    return v


def build_remediate(case: Path, volume: Path, *, dry_run: bool, include_suspicious: bool = False,
                    expect_plan: str | None = None) -> tuple[str, list[str], Path]:
    """A dry run (saves the plan in the case), or applying a reviewed plan.
    Applying always carries --expect-plan, so the CLI refuses if what it
    would do now differs from what was reviewed."""
    vol = _abs_dir(volume, "volume")
    argv = ["remediate", str(vol), "--case", str(case)]
    if include_suspicious:
        argv.append("--include-suspicious")
    if dry_run:
        argv.append("--dry-run")
    else:
        argv += ["--expect-plan", _fingerprint(expect_plan), "--yes"]
    return ("remediate_plan" if dry_run else "remediate"), argv, vol


def build_quarantine_remove(case: Path, archive: Path, volume: Path | None) -> tuple[str, list[str], Path | None]:
    arch = _archive_in(case, archive, "quarantine")
    argv = ["quarantine", "remove", str(arch), "--yes"]
    if volume is not None:
        argv += ["--root", str(_abs_dir(volume, "volume"))]
    return "quarantine_remove", argv, Path(volume) if volume else None


def build_undo(case: Path, archive: Path, volume: Path | None) -> tuple[str, list[str], Path | None]:
    arch = _archive_in(case, archive, "remediation")
    argv = ["remediate", "undo", str(arch), "--yes"]
    if volume is not None:
        argv += ["--root", str(_abs_dir(volume, "volume"))]
    return "remediate_undo", argv, Path(volume) if volume else None


# --- running ------------------------------------------------------------------------

class Runner:
    def __init__(self, lock_dir: Path, cli: list[str] | None = None):
        self.lock_dir = Path(lock_dir)
        self.lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cli = list(cli or CLI)
        self._lock = threading.Lock()
        self._busy: dict[str, str] = {}        # volume -> job id
        self._procs: dict[str, subprocess.Popen] = {}
        self._jobs: dict[str, Job] = {}

    # Locks ----------------------------------------------------------
    def _lock_path(self, volume: str) -> Path:
        return self.lock_dir / (hashlib.sha256(volume.encode()).hexdigest()[:16] + ".lock")

    def _acquire(self, job: Job):
        """Returns an open, flock'd file (or None if the job has no volume)."""
        if not job.volume:
            return None
        with self._lock:
            if job.volume in self._busy:
                raise JobError(f"another job ({self._busy[job.volume]}) is using this volume")
            fh = open(self._lock_path(job.volume), "a+")
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fh.close()
                raise JobError("another cybergrind-scanner process is using this volume")
            fh.seek(0)
            fh.truncate()
            fh.write(f"{job.id} {os.getpid()}\n")
            fh.flush()
            self._busy[job.volume] = job.id
            return fh

    def _release(self, job: Job, fh) -> None:
        with self._lock:
            if job.volume and self._busy.get(job.volume) == job.id:
                del self._busy[job.volume]
        if fh is not None:
            fcntl.flock(fh, fcntl.LOCK_UN)
            fh.close()

    # Jobs -------------------------------------------------------------
    def start(self, case: Path, built: tuple, *, secrets_env: dict | None = None) -> Job:
        kind, argv, volume = built
        case = Path(case)
        for k in (secrets_env or {}):
            if k not in SECRET_ENV:
                raise JobError(f"unexpected secret {k}")
        job = Job(id=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + secrets.token_hex(3),
                  kind=kind, case=str(case), argv=list(argv),
                  volume=os.path.realpath(volume) if volume else None)
        jd = jobs_dir(case)
        jd.mkdir(parents=True, exist_ok=True, mode=0o700)
        fh = self._acquire(job)
        try:
            log_fd = os.open(jd / f"{job.id}.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            env = {k: v for k, v in os.environ.items() if k not in SECRET_ENV}
            env.update(secrets_env or {})
            env["PYTHONUNBUFFERED"] = "1"
            proc = subprocess.Popen(self.cli + job.argv, cwd=REPO, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log_fd, stderr=subprocess.STDOUT, start_new_session=True,
                                    close_fds=True)
            os.close(log_fd)
        except Exception as e:
            self._release(job, fh)
            job.state, job.error, job.finished = "failed", f"{type(e).__name__}: {e}", _now()
            self._save(job)
            raise JobError(job.error)
        job.pid, job.state, job.started = proc.pid, "running", _now()
        with _ACTIVE_LOCK:
            _ACTIVE.add(job.id)
        with self._lock:
            self._procs[job.id] = proc
            self._jobs[job.id] = job
        self._save(job)
        threading.Thread(target=self._wait, args=(job, proc, fh), daemon=True).start()
        return job

    def _wait(self, job: Job, proc: subprocess.Popen, fh) -> None:
        code = proc.wait()
        job.exit_code = code
        if job.state != "cancelled":
            # CLI exit codes: 0 clean, 10/20/30 = verdicts (a finished scan), 1 aborted, 2 error.
            job.state = "done" if code in (0, 10, 20, 30) else "failed"
        job.finished = _now()
        self._save(job)
        self._release(job, fh)
        with self._lock:
            self._procs.pop(job.id, None)
        with _ACTIVE_LOCK:
            _ACTIVE.discard(job.id)

    def _save(self, job: Job) -> None:
        _write_private(jobs_dir(Path(job.case)) / f"{job.id}.json", json.dumps(job.record(), indent=2))

    def wait(self, job_id: str, timeout: float | None = None) -> Job:
        proc = self._procs.get(job_id)
        if proc is not None:
            proc.wait(timeout)
        for _ in range(200):     # let _wait finish its bookkeeping
            with self._lock:
                if job_id not in self._procs:
                    break
            threading.Event().wait(0.01)
        return self._jobs[job_id]

    def cancel(self, job_id: str, *, allow_writes: bool = False) -> bool:
        with self._lock:
            proc = self._procs.get(job_id)
            job = self._jobs.get(job_id)
        if proc is None or job is None:
            return False
        if job.writes and not allow_writes:
            raise JobError("write jobs can't be cancelled from the UI; if one is stuck, stop it from a "
                           "terminal and run the undo it prints")
        job.state = "cancelled"
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        return True

    def busy(self, volume: Path) -> str | None:
        with self._lock:
            return self._busy.get(os.path.realpath(volume))


def list_jobs(case: Path) -> list[dict]:
    """Job records for a case, newest first. Records left 'running' by a
    serve process that died are reported as orphaned (and fixed on disk)."""
    out = []
    jd = jobs_dir(case)
    # Snapshot first, read second. A job that leaves _ACTIVE before this line
    # has already saved its final record; one that joins after it has a live
    # pid. Checking membership after reading the file would race with a job
    # finishing in between and overwrite its final record with "orphaned".
    with _ACTIVE_LOCK:
        active = set(_ACTIVE)
    for p in sorted(jd.glob("*.json"), reverse=True) if jd.is_dir() else []:
        try:
            rec = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if rec.get("state") == "running" and rec.get("id") not in active and not _pid_alive(rec.get("pid")):
            rec["state"] = "orphaned"
            rec["error"] = "serve stopped while this job was running; check its log"
            try:
                _write_private(p, json.dumps(rec, indent=2))
            except OSError:
                pass
        out.append(rec)
    return out


def read_log(case: Path, job_id: str, offset: int = 0, limit: int = 256 * 1024) -> tuple[str, int]:
    """Log text from offset, and the next offset (for live tailing)."""
    if not job_id.replace("-", "").replace("T", "").replace("Z", "").isalnum():
        raise JobError("bad job id")
    p = jobs_dir(case) / f"{job_id}.log"
    with open(p, "rb") as f:
        f.seek(offset)
        data = f.read(limit)
    return data.decode("utf-8", "replace"), offset + len(data)
