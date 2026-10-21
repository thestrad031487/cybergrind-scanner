from __future__ import annotations
from abc import ABC, abstractmethod
from pathlib import Path
from cgscan.core import Property


class Check(ABC):
    """A single classifier. Returns the properties it finds for one file."""
    name: str = "check"

    @abstractmethod
    def run(self, path: Path) -> list[Property]:
        ...
