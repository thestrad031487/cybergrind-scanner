from __future__ import annotations
import os
from pathlib import Path
from cgscan.core import Property, Verdict
from cgscan.checks import Check
from cgscan.checks.hash_check import sha256_of
from cgscan.bloom import BloomFilter

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"


def _bloom_paths(explicit: Path | None) -> list[Path]:
    """Which known-good blooms to load, in priority order:
    1. an explicit path passed in (tests, one-off runs)
    2. CGSCAN_ALLOW_BLOOMS: several paths separated by ':' (os.pathsep)
    3. CGSCAN_NSRL_BLOOM: legacy single path
    4. every *.bloom in the repo's data/ dir (e.g. nsrl.bloom + known_good.bloom)
    """
    if explicit:
        return [Path(explicit)]
    multi = os.environ.get("CGSCAN_ALLOW_BLOOMS")
    if multi:
        return [Path(p) for p in multi.split(os.pathsep) if p]
    legacy = os.environ.get("CGSCAN_NSRL_BLOOM")
    if legacy:
        return [Path(legacy)]
    return sorted(DATA_DIR.glob("*.bloom"))


class AllowlistCheck(Check):
    """Flag files whose SHA-256 is in a known-good Bloom filter (NSRL and/or a
    local allowlist). Emits a CLEAN property used to suppress weak findings
    (never malware). Blooms are memory-mapped, so loading is cheap."""
    name = "allowlist"

    def __init__(self, bloom_path: Path | None = None):
        self.blooms: list[tuple[str, BloomFilter]] = [
            (p.stem, BloomFilter.load(p))
            for p in _bloom_paths(bloom_path) if p.exists()
        ]
        # kept for callers/tests that look at a single .bloom attribute
        self.bloom = self.blooms[0][1] if self.blooms else None

    def run(self, path: Path) -> list[Property]:
        if not self.blooms:
            return []
        digest = bytes.fromhex(sha256_of(path))
        for name, bf in self.blooms:
            if digest in bf:
                label = "NSRL" if name == "nsrl" else name
                return [Property(name=f"allowlist:{name}", weight=Verdict.CLEAN,
                                 detail=f"known-good ({label})")]
        return []
