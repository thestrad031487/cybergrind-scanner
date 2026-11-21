from __future__ import annotations
import hashlib, os
from pathlib import Path
import requests
from cgscan.core import Property, Verdict
from cgscan.checks import Check

MB_URL = "https://mb-api.abuse.ch/api/v1/"


def sha256_of(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


class HashCheck(Check):
    """Look a file's SHA-256 up on MalwareBazaar. A known sample => Malware.
    Skips cleanly (returns nothing) when no key is configured."""
    name = "hash"
    network = True

    def __init__(self, timeout: int = 20):
        self.key = os.environ.get("CGSCAN_MB_KEY", "").strip()
        self.timeout = timeout

    def run(self, path: Path) -> list[Property]:
        if not self.key:
            return []
        digest = sha256_of(path)
        r = requests.post(
            MB_URL,
            data={"query": "get_info", "hash": digest},
            headers={"Auth-Key": self.key},
            timeout=self.timeout,
        )
        r.raise_for_status()
        body = r.json()
        if body.get("query_status") != "ok":
            return []
        info = (body.get("data") or [{}])[0]
        family = info.get("signature") or info.get("file_type") or "unknown"
        return [Property(name="mb:known_sample", weight=Verdict.MALWARE,
                         detail=f"MalwareBazaar: {family}")]
