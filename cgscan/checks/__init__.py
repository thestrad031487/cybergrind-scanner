from __future__ import annotations
from abc import ABC, abstractmethod
from pathlib import Path
from cgscan.core import Property


class Check(ABC):
    """A single classifier. Returns the properties it finds for one file."""
    name: str = "check"
    # True for checks that call out to a remote service (MalwareBazaar).
    # Offline volume scans skip these for files already on an allowlist.
    network: bool = False

    @abstractmethod
    def run(self, path: Path) -> list[Property]:
        ...
