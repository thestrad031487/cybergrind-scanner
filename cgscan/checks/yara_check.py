from __future__ import annotations
import os
from pathlib import Path
import yara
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

    def __init__(self, rules_dir: Path, compiled: str | os.PathLike | None = None):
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
        props = []
        for m in self.rules.match(str(path), timeout=60):
            w = weight_for(m.meta)
            if w is None:
                continue
            detail = str(m.meta.get("description", ""))[:200]
            props.append(Property(name=f"yara:{m.rule}", weight=w, detail=detail))
        return props
