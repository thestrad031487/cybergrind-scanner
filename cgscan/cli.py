from __future__ import annotations
import argparse, sys
from pathlib import Path
from cgscan.core import ScanResult, Verdict
from cgscan.checks.yara_check import YaraCheck


def scan_path(target: Path, checks) -> list[ScanResult]:
    files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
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


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cgscan", description="CyberGrind property-based scanner")
    ap.add_argument("target", type=Path, help="file or directory to scan")
    ap.add_argument("--rules", type=Path, default=Path(__file__).parent.parent / "rules")
    args = ap.parse_args(argv)

    checks = [YaraCheck(args.rules)]
    results = scan_path(args.target, checks)

    flagged = [r for r in results if r.verdict > Verdict.CLEAN]
    for r in flagged:
        print(f"[{r.verdict.label().upper()}] {r.path}")
        for p in r.properties:
            print(f"    - {p.name} ({p.weight.label()}) {p.detail}")
    print(f"\nScanned {len(results)} file(s), {len(flagged)} flagged.")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
