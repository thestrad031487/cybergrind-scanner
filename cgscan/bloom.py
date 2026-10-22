"""Minimal Bloom filter for hash-membership tests. No third-party deps.
Serialized as: 4-byte magic, 8-byte nbits, 4-byte k, then the bit array."""
from __future__ import annotations
import hashlib, math, struct
from pathlib import Path

MAGIC = b"CGBF"


def _indexes(item: bytes, nbits: int, k: int):
    # Double hashing from one SHA-256: h1 + i*h2, Kirsch-Mitzenmacher.
    d = hashlib.sha256(item).digest()
    h1 = int.from_bytes(d[:8], "big")
    h2 = int.from_bytes(d[8:16], "big") | 1
    for i in range(k):
        yield (h1 + i * h2) % nbits


class BloomFilter:
    def __init__(self, nbits: int, k: int, bits: bytearray | None = None):
        self.nbits = nbits
        self.k = k
        self.bits = bits if bits is not None else bytearray((nbits + 7) // 8)

    @classmethod
    def sized_for(cls, n_items: int, fp_rate: float = 1e-6) -> "BloomFilter":
        nbits = max(8, int(-n_items * math.log(fp_rate) / (math.log(2) ** 2)))
        k = max(1, round((nbits / n_items) * math.log(2))) if n_items else 1
        return cls(nbits, k)

    def add(self, item: bytes) -> None:
        for idx in _indexes(item, self.nbits, self.k):
            self.bits[idx >> 3] |= 1 << (idx & 7)

    def __contains__(self, item: bytes) -> bool:
        return all(self.bits[idx >> 3] & (1 << (idx & 7))
                   for idx in _indexes(item, self.nbits, self.k))

    def save(self, path: Path) -> None:
        with path.open("wb") as f:
            f.write(MAGIC)
            f.write(struct.pack("<QI", self.nbits, self.k))
            f.write(self.bits)

    @classmethod
    def load(cls, path: Path) -> "BloomFilter":
        with path.open("rb") as f:
            if f.read(4) != MAGIC:
                raise ValueError("not a CGBF bloom file")
            nbits, k = struct.unpack("<QI", f.read(12))
            return cls(nbits, k, bytearray(f.read()))
