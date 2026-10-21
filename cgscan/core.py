"""Core scan model: properties accumulate on a file, then collapse to a verdict.
Mirrors the design seen in Scan & Clean: each check contributes properties;
a fixed priority order decides the final label."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class Verdict(IntEnum):
    CLEAN = 0
    PUP = 1
    SUSPICIOUS = 2
    MALWARE = 3

    def label(self) -> str:
        return self.name.capitalize()


@dataclass(frozen=True)
class Property:
    """One finding from one check. `weight` is the verdict it argues for."""
    name: str
    weight: Verdict
    detail: str = ""


@dataclass
class ScanResult:
    path: Path
    properties: list[Property] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, prop: Property) -> None:
        self.properties.append(prop)

    @property
    def verdict(self) -> Verdict:
        if not self.properties:
            return Verdict.CLEAN
        return max(p.weight for p in self.properties)
