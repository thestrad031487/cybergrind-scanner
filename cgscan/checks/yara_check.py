from __future__ import annotations
import os
from pathlib import Path
import yara
from cgscan import bigfile
from cgscan.core import Property, Verdict
from cgscan.checks import Check

_NAMED = {"malware": Verdict.MALWARE, "suspicious": Verdict.SUSPICIOUS, "pup": Verdict.PUP}
MIN_SCORE = 40


def weight_for(meta: dict) -> Verdict | None:
    """Pick the verdict a matching rule argues for.

    1. An explicit `weight` meta (malware / suspicious / pup) wins.
    2. Otherwise a 0-100 `score` meta, the signature-base / YARA Forge convention:
       80+ Malware, 60-79 Suspicious, 40-59 PUP, below 40 ignored (None).
    3. Otherwise Suspicious.
    """
    w = meta.get("weight")
    if w is not None:
        return _NAMED.get(str(w).lower(), Verdict.SUSPICIOUS)
    s = meta.get("score")
    if s is not None:
        try:
            n = int(s)
        except (TypeError, ValueError):
            return Verdict.SUSPICIOUS
        if n >= 80:
            return Verdict.MALWARE
        if n >= 60:
            return Verdict.SUSPICIOUS
        if n >= MIN_SCORE:
            return Verdict.PUP
        return None
    return Verdict.SUSPICIOUS


def rule_sources(dirs) -> dict[str, str]:
    """namespace -> path for every .yar / .yara file directly in each folder.
    Explicit suffixes, so a compiled .yarc sitting in the same folder is never
    mistaken for source."""
    sources = {}
    for d in dirs:
        d = Path(d)
        for p in sorted([*d.glob("*.yar"), *d.glob("*.yara")]):
            sources[f"{d.name}_{p.stem}"] = str(p)
    return sources


def compile_dirs(dirs) -> "yara.Rules | None":
    sources = rule_sources(dirs)
    return yara.compile(filepaths=sources) if sources else None


class YaraCheck(Check):
    name = "yara"

    def __init__(self, rules_dir: Path, compiled: str | os.PathLike | None = None,
                 big_bytes: int | None = None):
        # Files above this are scanned in bounded pieces (see bigfile.py).
        self.big_bytes = bigfile.big_file_bytes() if big_bytes is None else big_bytes
        compiled = compiled or os.environ.get("CGSCAN_YARA_COMPILED", "").strip() or None
        if compiled:
            # Only ever load .yarc files built locally by scripts/build_yara.py.
            # Compiled rules from anywhere else can be crafted to exploit the loader.
            self.rules = yara.load(str(compiled))
        else:
            self.rules = compile_dirs([rules_dir])

    def run(self, path: Path) -> list[Property]:
        if self.rules is None:
            return []
        size = path.stat().st_size
        if self.big_bytes and size > self.big_bytes:
            return self._run_big(path, size)
        return self._props(self.rules.match(str(path), timeout=60))

    def _props(self, matches, where: str = "", seen: set | None = None) -> list[Property]:
        props = []
        for m in matches:
            w = weight_for(m.meta)
            if w is None or (seen is not None and m.rule in seen):
                continue
            if seen is not None:
                seen.add(m.rule)
            detail = str(m.meta.get("description", ""))[:200]
            if where:
                detail = f"{detail} (in the {where})" if detail else f"in the {where}"
            props.append(Property(name=f"yara:{m.rule}", weight=w, detail=detail))
        return props

    def _run_big(self, path: Path, size: int) -> list[Property]:
        props, labels, seen = [], [], set()
        for label, data in bigfile.windows(path, size):
            labels.append(label)
            props += self._props(self.rules.match(data=data, timeout=60), label, seen)
        props.append(Property(name="scan:partial", weight=Verdict.CLEAN,
                              detail=bigfile.partial_note(size, labels)))
        return props
