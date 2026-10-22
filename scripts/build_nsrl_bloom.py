#!/usr/bin/env python3
"""Build data/nsrl.bloom from the NSRL modern-minimal RDS (RDSv3 SQLite).
Streams the SHA-256 column; never loads the whole DB into memory.

Usage:
  python scripts/build_nsrl_bloom.py /path/to/RDS_*.db data/nsrl.bloom
"""
import sqlite3, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from cgscan.bloom import BloomFilter


def table_and_col(cur):
    # RDSv3 minimal: FILE table with a sha256 column (name/case can vary).
    for tbl in ("FILE", "file"):
        try:
            cols = [c[1].lower() for c in cur.execute(f"PRAGMA table_info({tbl})")]
        except sqlite3.OperationalError:
            continue
        if not cols:
            continue
        for name in ("sha256", "sha_256", "sha-256"):
            if name in cols:
                real = [c[1] for c in cur.execute(f"PRAGMA table_info({tbl})")
                        if c[1].lower() == name][0]
                return tbl, real
    raise SystemExit("No FILE.sha256 column found; inspect schema with .tables/.schema")


def main(db_path, out_path):
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cur = con.cursor()
    tbl, col = table_and_col(cur)
    print(f"using {tbl}.{col}")
    (n,) = cur.execute(f"SELECT COUNT(*) FROM {tbl} WHERE {col} IS NOT NULL").fetchone()
    print(f"{n:,} sha256 rows; sizing bloom (fp 1e-6)...")
    bf = BloomFilter.sized_for(n, fp_rate=1e-6)
    done = 0
    for (h,) in cur.execute(f"SELECT {col} FROM {tbl} WHERE {col} IS NOT NULL"):
        try:
            bf.add(bytes.fromhex(h))
        except (ValueError, TypeError):
            continue
        done += 1
        if done % 1_000_000 == 0:
            print(f"  {done:,}/{n:,}")
    bf.save(Path(out_path))
    mb = Path(out_path).stat().st_size / 1e6
    print(f"wrote {out_path} ({mb:.1f} MB, {done:,} hashes)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: build_nsrl_bloom.py <rds.db> <out.bloom>")
    main(sys.argv[1], sys.argv[2])
