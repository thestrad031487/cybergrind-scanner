from __future__ import annotations
import argparse, json, os, sys
from datetime import datetime, timezone
from pathlib import Path
from cgscan.core import ScanResult, Verdict
from cgscan.config import load_env
from cgscan.checks.yara_check import YaraCheck
from cgscan.checks.hash_check import HashCheck
from cgscan.checks.fuzzy_check import FuzzyCheck
from cgscan.checks.allowlist_check import AllowlistCheck
from cgscan.offline import (DEFAULT_MAX_MB, is_readonly_mount, to_windows_path,
                            volume_state, walk_windows_volume)
from cgscan import bigfile
from cgscan import quarantine as qt
from cgscan import autoruns as ar

# Exit codes. Gaps leave room for future verdicts (e.g. EWS) without renumbering.
# 2 matches argparse's own usage-error code.
EXIT_CLEAN = 0
EXIT_ERROR = 2
EXIT_FOR_VERDICT = {
    Verdict.CLEAN: EXIT_CLEAN,
    Verdict.PUP: 10,
    Verdict.SUSPICIOUS: 20,
    Verdict.MALWARE: 30,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_file_list(src: str) -> list[Path]:
    """Newline-separated paths from a file, or from stdin when src is '-'.
    Blank lines are ignored."""
    if src == "-":
        text = sys.stdin.read()
    else:
        text = Path(src).read_text(encoding="utf-8", errors="surrogateescape")
    return [Path(line.rstrip("\r")) for line in text.split("\n") if line.strip()]


def _scan_one(f: Path, checks, skip_network_if_allowlisted: bool) -> ScanResult:
    r = ScanResult(path=f)
    for c in checks:
        allowlisted = any(p.name.startswith("allowlist:") for p in r.properties)
        if allowlisted and getattr(c, "skip_if_allowlisted", False):
            continue
        network = getattr(c, "network", False)
        if skip_network_if_allowlisted and network and allowlisted:
            continue
        try:
            if network and _NET_SLOTS is not None:
                with _NET_SLOTS:
                    props = c.run(f)
            else:
                props = c.run(f)
            for prop in props:
                r.add(prop)
        except Exception as e:
            r.errors.append(f"{c.name}: {e}")
    return r


# Set in the parent just before the worker pool forks, so workers inherit the
# checks (compiled YARA rules, catalog index) instead of building their own.
_WORKER: tuple | None = None
# Caps concurrent network lookups across all workers.
_NET_SLOTS = None
NET_CONCURRENCY = 2


def _work(f: Path) -> ScanResult:
    checks, skip = _WORKER
    return _scan_one(f, checks, skip)


def scan_files(files: list[Path], checks,
               skip_network_if_allowlisted: bool = False, jobs: int = 1) -> list[ScanResult]:
    """Run every check on every file. With skip_network_if_allowlisted, a file
    that already hit an allowlist (checks run in order, so put AllowlistCheck
    first) skips network checks. That keeps a whole-Windows-drive scan from
    sending 100k+ NSRL-known system files to MalwareBazaar. Local checks (YARA,
    TLSH) still run, so allowlisted files can still be caught as malware.

    With jobs > 1 the files are split across forked worker processes. Results
    come back in the same order as `files`, so output is identical."""
    global _WORKER, _NET_SLOTS
    if jobs <= 1 or len(files) < 2 * jobs:
        return [_scan_one(f, checks, skip_network_if_allowlisted) for f in files]
    import multiprocessing as mp
    for c in checks:
        prepare = getattr(c, "prepare", None)
        if prepare is not None:
            prepare()           # load shared state once, before the fork
    ctx = mp.get_context("fork")
    _WORKER = (checks, skip_network_if_allowlisted)
    _NET_SLOTS = ctx.BoundedSemaphore(NET_CONCURRENCY)
    try:
        # Pool forks its workers in the constructor, before it starts its own
        # helper threads, so the fork happens in a single-threaded process.
        with ctx.Pool(jobs) as pool:
            chunk = max(1, min(64, len(files) // (jobs * 16)))
            return list(pool.imap(_work, files, chunksize=chunk))
    finally:
        _WORKER = None
        _NET_SLOTS = None


def _signature_check(win_root: Path | None) -> list:
    """The Authenticode check, or nothing if `cryptography` isn't installed.
    On a Windows volume it also reads the signed catalogs in CatRoot."""
    try:
        from cgscan.checks.signature_check import SignatureCheck
    except ImportError as e:
        print(f"note: signature check disabled ({e}); "
              "pip install cryptography to enable it", file=sys.stderr)
        return []
    return [SignatureCheck(win_root)]


def scan_path(target: Path, checks, jobs: int = 1) -> list[ScanResult]:
    if target.is_file():
        files = [target]
    else:
        files = [p for p in target.rglob("*") if p.is_file()]
    return scan_files(files, checks, jobs=jobs)


def worst_verdict(results: list[ScanResult]) -> Verdict:
    return max((r.verdict for r in results), default=Verdict.CLEAN)


def exit_code_for(results: list[ScanResult]) -> int:
    """Worst verdict wins. If nothing was flagged but a check failed,
    the clean result is unverified, so report an error instead of 0."""
    worst = worst_verdict(results)
    if worst > Verdict.CLEAN:
        return EXIT_FOR_VERDICT[worst]
    if any(r.errors for r in results):
        return EXIT_ERROR
    return EXIT_CLEAN


def result_to_dict(r: ScanResult, win_root: Path | None = None,
                   drive: str = "C:") -> dict:
    d = {
        "path": str(r.path),
        "verdict": r.verdict.label(),
        "properties": [
            {"name": p.name, "weight": p.weight.label(), "detail": p.detail}
            for p in r.properties
        ],
        "errors": list(r.errors),
    }
    if win_root is not None:
        d["win_path"] = to_windows_path(win_root, r.path, drive)
    return d


def build_report(target, results: list[ScanResult], include_clean: bool,
                 started: str, skipped: int = 0, *, mode: str = "files",
                 win_root: Path | None = None, drive: str = "C:",
                 skipped_reasons: dict | None = None) -> dict:
    counts = {v.label().lower(): 0 for v in Verdict}
    for r in results:
        counts[r.verdict.label().lower()] += 1
    shown = results if include_clean else [
        r for r in results if r.verdict > Verdict.CLEAN or r.errors
    ]
    report = {
        "scanner": "cybergrind-scanner",
        "target": str(target),
        "mode": mode,
        "started": started,
        "finished": _now(),
        "verdict": worst_verdict(results).label(),
        "exit_code": exit_code_for(results),
        "summary": {
            "files": len(results),
            **counts,
            "with_errors": sum(1 for r in results if r.errors),
            "partial": sum(1 for r in results if any(p.name == "scan:partial" for p in r.properties)),
            "skipped": skipped,
        },
        "results": [result_to_dict(r, win_root, drive) for r in shown],
    }
    if skipped_reasons:
        report["summary"]["skipped_reasons"] = dict(skipped_reasons)
    return report


def _fatal(msg: str, target, as_json: bool, started: str) -> int:
    if as_json:
        print(json.dumps({
            "scanner": "cybergrind-scanner",
            "target": str(target),
            "started": started,
            "finished": _now(),
            "verdict": None,
            "exit_code": EXIT_ERROR,
            "error": msg,
        }, indent=2))
    else:
        print(f"error: {msg}", file=sys.stderr)
    return EXIT_ERROR


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    # `cgscan.cli quarantine list|restore|remove ARCHIVE`. To scan a file or
    # folder literally named "quarantine", pass it as ./quarantine.
    if argv and argv[0] == "quarantine":
        return qt.cli_main(argv[1:])
    if argv and argv[0] == "remediate":
        from cgscan import remediate
        return remediate.cli_main(argv[1:])
    if argv and argv[0] == "report":
        from cgscan import report
        return report.cli_main(argv[1:])
    if argv and argv[0] == "serve":
        from cgscan import web
        return web.cli_main(argv[1:])
    if argv and argv[0] == "volumes":
        from cgscan import volumes
        return volumes.cli_main(argv[1:])
    ap = argparse.ArgumentParser(prog="cgscan", description="CyberGrind property-based scanner")
    ap.add_argument("target", type=Path, nargs="?", help="file or directory to scan")
    ap.add_argument("--files-from", metavar="FILE",
                    help="scan the newline-separated paths in FILE ('-' for stdin) instead of a target")
    ap.add_argument("--rules", type=Path, default=Path(__file__).parent.parent / "rules")
    ap.add_argument("--big-file", type=int, metavar="MB",
                    help=f"files larger than MB get hashed and signature-checked in full, "
                         f"YARA on their first and last {bigfile.CHUNK_MB} MB (or the program "
                         f"without appended data), no TLSH (default {bigfile.BIG_FILE_MB}, "
                         "or CGSCAN_BIG_FILE_MB; 0 = scan everything whole)")
    ap.add_argument("--jobs", type=int, default=1, metavar="N",
                    help="scan with N worker processes (0 = one per CPU core; default 1). "
                         "Workers share the loaded rules, but each needs memory while it works")
    ap.add_argument("--json", action="store_true", help="print a JSON report to stdout")
    ap.add_argument("--all", action="store_true", help="include clean files in JSON output")
    ap.add_argument("--case", type=Path, metavar="DIR",
                    help="case folder for this machine: saves the JSON report there and puts "
                         "quarantine archives in DIR/quarantine (see `report`)")
    win = ap.add_argument_group("offline Windows volume")
    win.add_argument("--windows", action="store_true",
                     help="target is the root of a mounted Windows volume: must be "
                          "read-only, skips pagefile/hiberfil/System Volume Information, "
                          "never follows junctions, reports C:\\ paths")
    win.add_argument("--drive", default="C:", help="drive letter used in reported paths (default C:)")
    win.add_argument("--max-size", type=int, metavar="MB",
                     help=f"skip files larger than MB (default {DEFAULT_MAX_MB} with "
                          "--windows, no limit otherwise; 0 = no limit). Files over "
                          "--big-file are scanned in bounded pieces, not skipped")
    win.add_argument("--allow-rw", action="store_true",
                     help="scan a --windows target even if it is mounted read-write")
    win.add_argument("--autoruns", action="store_true",
                     help="also list what autostarts (Run keys, services, tasks, Startup "
                          "folders) from the volume's hives and link each to its file's verdict")
    win.add_argument("--autoruns-only", action="store_true",
                     help="quick triage: list autoruns and scan only the files they launch")
    q = ap.add_argument_group("quarantine")
    q.add_argument("--quarantine", action="store_true",
                   help="copy Malware files into an encrypted archive (nothing is deleted; "
                        "use `quarantine remove` afterwards)")
    q.add_argument("--quarantine-suspicious", action="store_true",
                   help="also quarantine Suspicious files (implies --quarantine)")
    q.add_argument("--quarantine-dir", type=Path, default=qt.DEFAULT_DIR,
                   help="where archives go (default data/quarantine); must not be on the target")
    args = ap.parse_args(argv)
    if args.quarantine_suspicious:
        args.quarantine = True
    if args.case is not None and args.quarantine_dir == qt.DEFAULT_DIR:
        args.quarantine_dir = args.case / "quarantine"
    if args.autoruns_only:
        args.autoruns = True
    if args.autoruns and not args.windows:
        ap.error("--autoruns needs --windows")
    if (args.target is None) == (args.files_from is None):
        ap.error("give either a target or --files-from, not both")
    if args.windows and args.files_from is not None:
        ap.error("--windows needs a target directory, not --files-from")
    if args.jobs < 0:
        ap.error("--jobs must be 0 or more")
    jobs = args.jobs or (os.cpu_count() or 1)
    started = _now()
    label = args.target if args.target is not None else f"files-from:{args.files_from}"
    skipped = 0
    skipped_reasons: dict = {}
    autoruns = None
    volume = None
    mode = "files"
    win_root = None
    max_mb = args.max_size if args.max_size is not None else (DEFAULT_MAX_MB if args.windows else 0)

    if args.windows:
        mode = "offline-windows"
        try:
            if not args.target.is_dir():
                return _fatal(f"--windows target must be a directory: {args.target}",
                              label, args.json, started)
            if not args.allow_rw and not is_readonly_mount(args.target):
                return _fatal(f"{args.target} is mounted read-write; remount read-only "
                              "(mount -o remount,ro) or pass --allow-rw",
                              label, args.json, started)
        except OSError as e:
            return _fatal(f"cannot inspect {args.target}: {e}", label, args.json, started)
        win_root = args.target.resolve()
        volume = volume_state(win_root)
        if volume.get("dirty"):
            print("warning: this NTFS volume is marked dirty (Windows didn't shut down cleanly). "
                  "Recent writes may be missing; don't remediate or delete until Windows has run "
                  "chkdsk.", file=sys.stderr)
        if args.autoruns:
            try:
                ar.require()
            except RuntimeError as e:
                return _fatal(str(e), label, args.json, started)
            autoruns = ar.collect(win_root, args.drive)
        if args.autoruns_only:
            files = autoruns.targets()
        else:
            walk = walk_windows_volume(win_root, max_mb * 1024 * 1024)
            files, skipped, skipped_reasons = walk.files, walk.skipped, walk.skipped_reasons
        label = f"windows:{win_root}"
    elif args.files_from is not None:
        try:
            listed = read_file_list(args.files_from)
        except OSError as e:
            return _fatal(f"cannot read file list: {e}", label, args.json, started)
        # Files can vanish between listing and scanning (CI churn); skip them, but count them.
        files = []
        for p in listed:
            try:
                if p.is_file() and not p.is_symlink():
                    files.append(p)
                    continue
            except OSError:
                pass
            skipped += 1
    else:
        try:
            exists = args.target.exists()
        except PermissionError:
            return _fatal(f"permission denied: {args.target}", label, args.json, started)
        if not exists:
            return _fatal(f"target does not exist: {args.target}", label, args.json, started)
        files = None

    load_env()
    if args.case is not None:
        try:
            qt.check_dest(args.case, win_root if win_root is not None else (
                args.target if args.target is not None and args.target.is_dir() else None))
            args.case.mkdir(parents=True, exist_ok=True, mode=0o700)
        except (qt.QuarantineError, OSError) as e:
            return _fatal(f"case folder: {e}", label, args.json, started)
    password = None
    if args.quarantine:
        # Ask before a long scan, not after it.
        try:
            scan_root = win_root if win_root is not None else (
                args.target if args.target is not None and args.target.is_dir() else None)
            qt.check_dest(args.quarantine_dir, scan_root)
            qt._need_pyzipper()
            password = qt.get_password(confirm=True)
        except qt.QuarantineError as e:
            return _fatal(str(e), label, args.json, started)
    try:
        big = (args.big_file * bigfile.MB if args.big_file is not None
               else bigfile.big_file_bytes())
        checks = [AllowlistCheck(), *_signature_check(win_root),
                  YaraCheck(args.rules, big_bytes=big), HashCheck(), FuzzyCheck(big_bytes=big)]
    except Exception as e:
        return _fatal(f"failed to initialise checks: {e}", label, args.json, started)

    if files is not None:
        results = scan_files(files, checks, skip_network_if_allowlisted=args.windows,
                             jobs=jobs)
    else:
        results = scan_path(args.target, checks, jobs=jobs)
    code = exit_code_for(results)

    qrep = None
    if args.quarantine:
        min_v = Verdict.SUSPICIOUS if args.quarantine_suspicious else Verdict.MALWARE
        try:
            qrep = qt.quarantine(results, password, args.quarantine_dir, min_verdict=min_v,
                                 mode=mode, win_root=win_root, drive=args.drive)
        except (OSError, qt.QuarantineError) as e:
            qrep = qt.QuarantineReport(failed=[{"path": None, "error": f"quarantine: {e}"}])
        # The exit code still reports the verdict. A failed quarantine on a
        # clean-looking run would otherwise read as success, so flag that.
        if qrep.failed and code == EXIT_CLEAN:
            code = EXIT_ERROR

    if autoruns is not None:
        ar.link(autoruns, results, qrep.quarantined if qrep is not None else None)
        sig = next((c for c in checks if getattr(c, "name", "") == "signature"), None)
        if sig is not None:
            ar.annotate_signatures(autoruns, sig.describe)

    if args.json or args.case is not None:
        report = build_report(label, results, args.all, started, skipped,
                              mode=mode, win_root=win_root, drive=args.drive,
                              skipped_reasons=skipped_reasons)
        if qrep is not None:
            report["quarantine"] = qrep.to_dict()
            report["exit_code"] = code
        if volume is not None:
            report["volume"] = volume
        if autoruns is not None:
            report["autoruns"] = autoruns.to_dict()
            if args.autoruns_only:
                report["mode"] = "offline-windows-autoruns"
        if args.case is not None:
            out = args.case / f"scan-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(report, f, indent=2)
            if not args.json:
                print(f"Case report saved: {out}", file=sys.stderr)
        if args.json:
            print(json.dumps(report, indent=2))
            return code

    def shown_path(r):
        return to_windows_path(win_root, r.path, args.drive) if win_root else r.path

    flagged = [r for r in results if r.verdict > Verdict.CLEAN]
    for r in flagged:
        print(f"[{r.verdict.label().upper()}] {shown_path(r)}")
        for p in r.properties:
            print(f"    - {p.name} ({p.weight.label()}) {p.detail}")
    for r in results:
        for err in r.errors:
            print(f"[ERROR] {shown_path(r)}: {err}", file=sys.stderr)
    extra = f", {skipped} skipped" if skipped else ""
    if skipped_reasons:
        extra += " (" + ", ".join(f"{k} {v}" for k, v in sorted(skipped_reasons.items())) + ")"
    partial = sum(1 for r in results if any(p.name == "scan:partial" for p in r.properties))
    if partial:
        extra += f", {partial} large file(s) only partly searched by YARA"
    if autoruns is not None:
        _print_autoruns(autoruns)
    if qrep is not None:
        print()
        for item in qrep.quarantined:
            print(f"[QUARANTINED] {item.get('win_path') or item['path']}")
        for item in qrep.not_actioned:
            shown = (to_windows_path(win_root, Path(item['path']), args.drive)
                     if win_root else item['path'])
            print(f"[NOT ACTIONED] {shown} ({item['reason']})")
        for item in qrep.failed:
            print(f"[QUARANTINE FAILED] {item['path']}: {item['error']}", file=sys.stderr)
        if qrep.archive:
            print(f"Archive: {qrep.archive}\nOriginals are untouched. Review with "
                  f"`quarantine list`, delete with `quarantine remove`.")
    print(f"\nScanned {len(results)} file(s), {len(flagged)} flagged{extra}. Exit {code}.")
    return code


def _print_autoruns(rep) -> None:
    d = rep.to_dict()
    hives = ", ".join(f"{k} {v}" for k, v in d["hives"].items())
    s = d["summary"]
    print(f"\nAutoruns: {s['entries']} entries ({hives}); {s['noteworthy']} noteworthy, "
          f"{s['linked_to_flagged']} launch a flagged file")
    for e in rep.entries:
        if not e.noteworthy:
            continue
        tag = (e.verdict or "note").upper() if e.verdict not in (None, "Clean") else "NOTE"
        who = f" [{e.user}]" if e.user else ""
        print(f"  [{tag}] {e.location}{who}  {e.name}")
        if e.command:
            print(f"      cmd: {e.command[:200]}")
        for t in e.targets:
            state = "" if t.exists else " (missing)"
            print(f"      -> {t.win_path}{state}" + (f"  [{t.role}]" if t.role != "image" else "")
                  + (f"  ({ar.signature_label(t.signature)})" if t.signature else ""))
        if e.quarantine_ids:
            print(f"      quarantine item(s): {', '.join(e.quarantine_ids)}")
        print(f"      flags: {', '.join(e.flags) or '-'}")
    if rep.defender_exclusions:
        print(f"  Defender exclusions ({len(rep.defender_exclusions)}):")
        for x in rep.defender_exclusions:
            print(f"      {x['type']}: {x['value']}  ({x['source']})")
    for err in rep.errors:
        print(f"  [AUTORUNS ERROR] {err}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
