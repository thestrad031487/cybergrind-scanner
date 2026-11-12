#!/usr/bin/env python3
"""Compile YARA rule folders into one .yarc file for fast loading.

Each folder's top-level .yar / .yara files are compiled (not subfolders).
The output is written to a temp name and swapped in, so a scanner that is
loading the old file never sees a half-written one.

usage: build_yara.py OUT.yarc RULES_DIR [RULES_DIR ...]
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cgscan.checks.yara_check import compile_dirs, rule_sources  # noqa: E402


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    out, dirs = Path(argv[1]), argv[2:]
    files = rule_sources(dirs)
    if not files:
        print("no .yar/.yara files found", file=sys.stderr)
        return 1
    rules = compile_dirs(dirs)
    count = sum(1 for _ in rules)
    tmp = out.with_name(out.name + ".tmp")
    rules.save(str(tmp))
    os.replace(tmp, out)
    print(f"wrote {out} ({out.stat().st_size / 1e6:.1f} MB, {count:,} rules "
          f"from {len(files)} file(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
