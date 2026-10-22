from __future__ import annotations
import os
from pathlib import Path


def load_env(path: Path = Path(__file__).parent.parent / ".env") -> None:
    """Minimal .env loader: KEY=value lines into os.environ (no overwrite)."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())
