"""Minimal Bloom filter for hash-membership tests. No third-party deps.
Serialized as: 4-byte magic, 8-byte nbits, 4-byte k, then the bit array.

load() memory-maps the file read-only by default, so a 1.5 GB NSRL bloom
costs a few MB per process instead of being copied into RAM.
"""
from __future__ import annotations
import hashlib, math, mmap, struct
from pathlib import Path

MAGIC = b"CGBF"
HEADER = struct.Struct("<QI")          # nbits, k
HEADER_LEN = len(MAGIC) + HEADER.size  # 16 bytes


def _indexes(item: bytes, nbits: int, k: int):
    # Double hashing from one SHA-256: h1 + i*h2, Kirsch-Mitzenmacher.
    d = hashlib.sha256(item).digest()
    h1 = int.from_bytes(d[:8], "big")
    h2 = int.from_bytes(d[8:16], "big") | 1
    for i in range(k):
        yield (h1 + i * h2) % nbits


class BloomFilter:
    def __init__(self, nbits: int, k: int,
                 bits: bytearray | memoryview | None = None):
        self.nbits = nbits
        self.k = k
        self.bits = bits if bits is not None else bytearray((nbits + 7) // 8)
        self._mm: mmap.mmap | None = None
        self._fh = None

    @classmethod
    def sized_for(cls, n_items: int, fp_rate: float = 1e-6) -> "BloomFilter":
        nbits = max(8, int(-n_items * math.log(fp_rate) / (math.log(2) ** 2)))
        k = max(1, round((nbits / n_items) * math.log(2))) if n_items else 1
        return cls(nbits, k)

    @property
    def readonly(self) -> bool:
        return isinstance(self.bits, memoryview) and self.bits.readonly

    def add(self, item: bytes) -> None:
        if self.readonly:
            raise ValueError("bloom was loaded read-only (mmap); "
                             "use load(path, use_mmap=False) to modify it")
        for idx in _indexes(item, self.nbits, self.k):
            self.bits[idx >> 3] |= 1 << (idx & 7)

    def __contains__(self, item: bytes) -> bool:
        return all(self.bits[idx >> 3] & (1 << (idx & 7))
                   for idx in _indexes(item, self.nbits, self.k))

    def save(self, path: Path) -> None:
        with Path(path).open("wb") as f:
            f.write(MAGIC)
            f.write(HEADER.pack(self.nbits, self.k))
            f.write(self.bits)

    @classmethod
    def load(cls, path: Path, *, use_mmap: bool = True) -> "BloomFilter":
        path = Path(path)
        fh = path.open("rb")
        try:
            if fh.read(len(MAGIC)) != MAGIC:
                raise ValueError("not a CGBF bloom file")
            nbits, k = HEADER.unpack(fh.read(HEADER.size))
            nbytes = (nbits + 7) // 8
            if not use_mmap:
                bits = bytearray(nbytes)
                if fh.readinto(bits) != nbytes:
                    raise ValueError("truncated bloom file")
                fh.close()
                return cls(nbits, k, bits)
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            fh.close()
            raise
        if len(mm) < HEADER_LEN + nbytes:
            mm.close()
            fh.close()
            raise ValueError("truncated bloom file")
        bf = cls(nbits, k, memoryview(mm)[HEADER_LEN:HEADER_LEN + nbytes])
        bf._mm, bf._fh = mm, fh
        return bf

    def close(self) -> None:
        if self._mm is not None:
            self.bits.release()   # memoryview must go before the mmap
            self._mm.close()
            self._fh.close()
            self._mm = self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
