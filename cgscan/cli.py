from __future__ import annotations
import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
from cgscan.core import ScanResult, Verdict
from cgscan.config import load_env
from cgscan.checks.yara_check import YaraCheck
from cgscan.checks.hash_check import HashCheck
from cgscan.checks.fuzzy_check import FuzzyCheck
from cgscan.checks.allowlist_check import AllowlistCheck
from cgscan.offline import (DEFAULT_MAX_MB, is_readonly_mount, to_windows_path,
                            walk_windows_volume)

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


def scan_files(files: list[Path], checks,
               skip_network_if_allowlisted: bool = False) -> list[ScanResult]:
    """Run every check on every file. With skip_network_if_allowlisted, a file
    that already hit an allowlist (checks run in order, so put AllowlistCheck
    first) skips network checks. That keeps a whole-Windows-drive scan from
    sending 100k+ NSRL-known system files to MalwareBazaar. Local checks (YARA,
    TLSH) still run, so allowlisted files can still be caught as malware."""
    results = []
    for f in files:
        r = ScanResult(path=f)
        for c in checks:
            if (skip_network_if_allowlisted and getattr(c, "network", False)
                    and any(p.name.startswith("allowlist:") for p in r.properties)):
                continue
            try:
                for prop in c.run(f):
                    r.add(prop)
            except Exception as e:
                r.errors.append(f"{c.name}: {e}")
        results.append(r)
    return results


def scan_path(target: Path, checks) -> list[ScanResult]:
    if target.is_file():
        files = [target]
    else:
        files = [p for p in target.rglob("*") if p.is_file()]
    return scan_files(files, checks)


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
    ap = argparse.ArgumentParser(prog="cgscan", description="CyberGrind property-based scanner")
    ap.add_argument("target", type=Path, nargs="?", help="file or directory to scan")
    ap.add_argument("--files-from", metavar="FILE",
                    help="scan the newline-separated paths in FILE ('-' for stdin) instead of a target")
    ap.add_argument("--rules", type=Path, default=Path(__file__).parent.parent / "rules")
    ap.add_argument("--json", action="store_true", help="print a JSON report to stdout")
    ap.add_argument("--all", action="store_true", help="include clean files in JSON output")
    win = ap.add_argument_group("offline Windows volume")
    win.add_argument("--windows", action="store_true",
                     help="target is the root of a mounted Windows volume: must be "
                          "read-only, skips pagefile/hiberfil/System Volume Information, "
                          "never follows junctions, reports C:\\ paths")
    win.add_argument("--drive", default="C:", help="drive letter used in reported paths (default C:)")
    win.add_argument("--max-size", type=int, metavar="MB",
                     help=f"skip files larger than MB (default {DEFAULT_MAX_MB} with "
                          "--windows, no limit otherwise; 0 = no limit)")
    win.add_argument("--allow-rw", action="store_true",
                     help="scan a --windows target even if it is mounted read-write")
    args = ap.parse_args(argv)
    if (args.target is None) == (args.files_from is None):
        ap.error("give either a target or --files-from, not both")
    if args.windows and args.files_from is not None:
        ap.error("--windows needs a target directory, not --files-from")
    started = _now()
    label = args.target if args.target is not None else f"files-from:{args.files_from}"
    skipped = 0
    skipped_reasons: dict = {}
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
    try:
        checks = [AllowlistCheck(), YaraCheck(args.rules), HashCheck(), FuzzyCheck()]
    except Exception as e:
        return _fatal(f"failed to initialise checks: {e}", label, args.json, started)

    if files is not None:
        results = scan_files(files, checks, skip_network_if_allowlisted=args.windows)
    else:
        results = scan_path(args.target, checks)
    code = exit_code_for(results)

    if args.json:
        print(json.dumps(build_report(label, results, args.all, started, skipped,
                                      mode=mode, win_root=win_root, drive=args.drive,
                                      skipped_reasons=skipped_reasons), indent=2))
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
    print(f"\nScanned {len(results)} file(s), {len(flagged)} flagged{extra}. Exit {code}.")
    return code


if __name__ == "__main__":
    sys.exit(main())
