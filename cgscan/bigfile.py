"""Bounded scanning for large files.

Big files used to be skipped, and padding a file past a scanner's size limit
is a known way to get malware through. Now only the content checks that need
the whole file in memory change behaviour above BIG_FILE_MB:

* hashes, allowlists and signatures still read the whole file, in chunks;
* YARA scans the first and last CHUNK_MB, or, for a Windows program, the
  program itself without whatever was appended after its last section (the
  usual padding trick), so rules see the program's real size;
* TLSH is skipped (it needs the whole file in memory).

The middle of a big non-program file isn't searched by YARA. Results say so
(`scan:partial`), so a partial scan never passes for a full one.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

BIG_FILE_MB = 200
CHUNK_MB = 64
MB = 1024 * 1024


def big_file_bytes() -> int:
    """Threshold from CGSCAN_BIG_FILE_MB, else BIG_FILE_MB. 0 disables."""
    raw = os.environ.get("CGSCAN_BIG_FILE_MB", "").strip()
    try:
        return int(raw) * MB if raw else BIG_FILE_MB * MB
    except ValueError:
        return BIG_FILE_MB * MB


def pe_image_end(fh, size: int) -> int | None:
    """Byte offset where a PE file's last section ends, or None if this
    isn't a PE file. Anything after it is overlay (appended data)."""
    fh.seek(0)
    head = fh.read(4096)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", head, 0x3C)[0]
    if pe > 64 * 1024 or pe + 24 > size:
        return None
    if pe + 24 > len(head):
        fh.seek(0)
        head = fh.read(pe + 24 + 0x1000)
    if head[pe:pe + 4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", head, pe + 6)
    optsize, = struct.unpack_from("<H", head, pe + 20)
    table = pe + 24 + optsize
    need = table + 40 * nsec
    if nsec == 0 or nsec > 96 or need > size:
        return None
    if need > len(head):
        fh.seek(0)
        head = fh.read(need)
    end = table + 40 * nsec
    for i in range(nsec):
        rawsize, rawptr = struct.unpack_from("<II", head, table + 40 * i + 16)
        if rawsize and rawptr:
            end = max(end, rawptr + rawsize)
    return min(end, size)


def windows(path: Path, size: int, chunk: int = CHUNK_MB * MB):
    """Yield (label, bytes) pieces of a big file for content scanning, one
    piece in memory at a time."""
    with open(path, "rb") as fh:
        image_end = pe_image_end(fh, size)
        if image_end is not None and image_end <= chunk:
            fh.seek(0)
            yield "program without appended data", fh.read(image_end)
            covered = image_end
        else:
            fh.seek(0)
            yield f"first {human(chunk)}", fh.read(chunk)
            covered = chunk
        if size > covered:
            start = max(covered, size - chunk)
            fh.seek(start)
            yield f"last {human(size - start)}", fh.read(size - start)


def human(n: int) -> str:
    for unit, div in (("GB", MB * 1024), ("MB", MB), ("KB", 1024)):
        if n >= div:
            v = n / div
            return f"{v:.0f} {unit}" if v >= 10 or v == int(v) else f"{v:.1f} {unit}"
    return f"{n} bytes"


def partial_note(size: int, labels: list[str]) -> str:
    return (f"large file ({human(size)}): YARA scanned the {' and the '.join(labels)}; "
            "TLSH skipped")
