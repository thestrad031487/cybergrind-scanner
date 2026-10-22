#!/usr/bin/env python3
"""Build a known-good Bloom filter from a newline-delimited list of SHA-256
hashes. Accepts raw hashes or `sha256sum` output (hash is the first field).

  python scripts/build_bloom_from_hashes.py hashes.txt data/known_good.bloom
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from cgscan.bloom import BloomFilter


def read_hashes(path):
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tok = line.split()[0].lower()
        if len(tok) == 64 and all(c in "0123456789abcdef" for c in tok):
            yield tok


def main(src, out):
    hashes = list(dict.fromkeys(read_hashes(src)))
    if not hashes:
        sys.exit("no valid SHA-256 hashes found")
    bf = BloomFilter.sized_for(len(hashes), fp_rate=1e-6)
    for h in hashes:
        bf.add(bytes.fromhex(h))
    bf.save(Path(out))
    print(f"wrote {out} ({Path(out).stat().st_size/1e6:.2f} MB, {len(hashes):,} hashes)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: build_bloom_from_hashes.py <hashes.txt> <out.bloom>")
    main(sys.argv[1], sys.argv[2])
