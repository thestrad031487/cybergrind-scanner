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


def scan_path(target: Path, checks) -> list[ScanResult]:
    if target.is_file():
        files = [target]
    else:
        files = [p for p in target.rglob("*") if p.is_file()]
    results = []
    for f in files:
        r = ScanResult(path=f)
        for c in checks:
            try:
                for prop in c.run(f):
                    r.add(prop)
            except Exception as e:
                r.errors.append(f"{c.name}: {e}")
        results.append(r)
    return results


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


def result_to_dict(r: ScanResult) -> dict:
    return {
        "path": str(r.path),
        "verdict": r.verdict.label(),
        "properties": [
            {"name": p.name, "weight": p.weight.label(), "detail": p.detail}
            for p in r.properties
        ],
        "errors": list(r.errors),
    }


def build_report(target: Path, results: list[ScanResult], include_clean: bool,
                 started: str) -> dict:
    counts = {v.label().lower(): 0 for v in Verdict}
    for r in results:
        counts[r.verdict.label().lower()] += 1
    shown = results if include_clean else [
        r for r in results if r.verdict > Verdict.CLEAN or r.errors
    ]
    return {
        "scanner": "cybergrind-scanner",
        "target": str(target),
        "started": started,
        "finished": _now(),
        "verdict": worst_verdict(results).label(),
        "exit_code": exit_code_for(results),
        "summary": {
            "files": len(results),
            **counts,
            "with_errors": sum(1 for r in results if r.errors),
        },
        "results": [result_to_dict(r) for r in shown],
    }


def _fatal(msg: str, target: Path, as_json: bool, started: str) -> int:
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
    ap.add_argument("target", type=Path, help="file or directory to scan")
    ap.add_argument("--rules", type=Path, default=Path(__file__).parent.parent / "rules")
    ap.add_argument("--json", action="store_true", help="print a JSON report to stdout")
    ap.add_argument("--all", action="store_true", help="include clean files in JSON output")
    args = ap.parse_args(argv)
    started = _now()

    if not args.target.exists():
        return _fatal(f"target does not exist: {args.target}", args.target, args.json, started)

    load_env()
    try:
        checks = [AllowlistCheck(), YaraCheck(args.rules), HashCheck(), FuzzyCheck()]
    except Exception as e:
        return _fatal(f"failed to initialise checks: {e}", args.target, args.json, started)

    results = scan_path(args.target, checks)
    code = exit_code_for(results)

    if args.json:
        print(json.dumps(build_report(args.target, results, args.all, started), indent=2))
        return code

    flagged = [r for r in results if r.verdict > Verdict.CLEAN]
    for r in flagged:
        print(f"[{r.verdict.label().upper()}] {r.path}")
        for p in r.properties:
            print(f"    - {p.name} ({p.weight.label()}) {p.detail}")
    for r in results:
        for err in r.errors:
            print(f"[ERROR] {r.path}: {err}", file=sys.stderr)
    print(f"\nScanned {len(results)} file(s), {len(flagged)} flagged. Exit {code}.")
    return code


if __name__ == "__main__":
    sys.exit(main())
