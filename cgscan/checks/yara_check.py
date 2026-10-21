from __future__ import annotations
from pathlib import Path
import yara
from cgscan.core import Property, Verdict
from cgscan.checks import Check


class YaraCheck(Check):
    name = "yara"

    def __init__(self, rules_dir: Path):
        sources = {p.stem: str(p) for p in rules_dir.glob("*.yar*")}
        self.rules = yara.compile(filepaths=sources) if sources else None

    def run(self, path: Path) -> list[Property]:
        if self.rules is None:
            return []
        matches = self.rules.match(str(path), timeout=60)
        props = []
        for m in matches:
            w = {"malware": Verdict.MALWARE, "suspicious": Verdict.SUSPICIOUS,
                 "pup": Verdict.PUP}.get(str(m.meta.get("weight", "suspicious")).lower(),
                                          Verdict.SUSPICIOUS)
            props.append(Property(name=f"yara:{m.rule}", weight=w,
                                  detail=m.meta.get("description", "")))
        return props
