from __future__ import annotations
import os
from pathlib import Path
from cgscan.core import Property, Verdict
from cgscan.checks import Check
from cgscan.checks.hash_check import sha256_of
from cgscan.bloom import BloomFilter


class AllowlistCheck(Check):
    """Flag files whose SHA-256 is in a known-good Bloom filter (e.g. NSRL).
    Emits a CLEAN property used to suppress weak findings (never malware)."""
    name = "allowlist"

    def __init__(self, bloom_path: Path | None = None):
        bp = bloom_path or Path(os.environ.get(
            "CGSCAN_NSRL_BLOOM",
            str(Path(__file__).parent.parent.parent / "data" / "nsrl.bloom")))
        self.bloom = BloomFilter.load(bp) if bp.exists() else None

    def run(self, path: Path) -> list[Property]:
        if self.bloom is None:
            return []
        digest = bytes.fromhex(sha256_of(path))
        if digest in self.bloom:
            return [Property(name="allowlist:nsrl", weight=Verdict.CLEAN,
                             detail="known-good (NSRL)")]
        return []
