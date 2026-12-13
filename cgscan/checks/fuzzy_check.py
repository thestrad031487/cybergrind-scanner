from __future__ import annotations
import os
from pathlib import Path
import tlsh
from cgscan import bigfile
from cgscan.core import Property, Verdict
from cgscan.checks import Check

# TLSH distance: 0 == identical. Lower = more similar. ~<=100 is a strong match;
# tune per your tolerance for false positives.
DEFAULT_THRESHOLD = 100


def tlsh_of(path: Path) -> str | None:
    data = path.read_bytes()
    if len(data) < 50:          # TLSH needs some minimum input
        return None
    h = tlsh.hash(data)
    return h if h and h != "TNULL" else None


class FuzzyCheck(Check):
    """Flag files similar (by TLSH distance) to a local known-bad digest set.
    known_bad file: one entry per line, 'TLSH_DIGEST  label' (label optional)."""
    name = "fuzzy"

    def __init__(self, known_bad: Path | None = None, threshold: int | None = None,
                 big_bytes: int | None = None):
        # TLSH reads the whole file into memory, so big files are skipped.
        self.big_bytes = bigfile.big_file_bytes() if big_bytes is None else big_bytes
        self.threshold = threshold if threshold is not None else int(
            os.environ.get("CGSCAN_TLSH_THRESHOLD", DEFAULT_THRESHOLD))
        self.known: list[tuple[str, str]] = []
        kb = known_bad or (Path(__file__).parent.parent.parent / "rules" / "known_bad.tlsh")
        if kb.exists():
            for line in kb.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                self.known.append((parts[0], parts[1] if len(parts) > 1 else "unknown"))

    def run(self, path: Path) -> list[Property]:
        if not self.known:
            return []
        try:
            if self.big_bytes and path.stat().st_size > self.big_bytes:
                return []
            h = tlsh_of(path)
        except Exception:
            return []
        if not h:
            return []
        best = None
        for digest, label in self.known:
            try:
                d = tlsh.diff(h, digest)
            except ValueError:
                continue
            if d <= self.threshold and (best is None or d < best[0]):
                best = (d, label)
        if best is None:
            return []
        dist, label = best
        return [Property(name="fuzzy:tlsh_match", weight=Verdict.SUSPICIOUS,
                         detail=f"TLSH distance {dist} to known-bad ({label})")]
