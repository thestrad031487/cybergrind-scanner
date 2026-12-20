"""Minimal read-only NTFS reader.

Answers a few questions about a partition without mounting it: is it marked
dirty, does it hold Windows, is it hibernated. It opens the device read-only,
finds files by walking directory indexes, and reads the first bytes of a file.
It can't write, and it isn't a general NTFS driver.

The disk may be damaged or hostile, so every size and loop is bounded and any
inconsistency raises VolumeError instead of producing a guess.
"""
from __future__ import annotations

import struct
from pathlib import Path

NTFS_VOLUME_DIRTY = 0x0001
MFT, LOGFILE, VOLUME, ROOT = 0, 2, 3, 5 # fixed MFT record numbers
ATTR_LIST, VOLUME_NAME, VOLUME_INFORMATION = 0x20, 0x60, 0x70
DATA, INDEX_ROOT, INDEX_ALLOCATION = 0x80, 0x90, 0xA0
MAX_RUNS = 100_000
MAX_INDEX_BLOCKS = 20_000               # System32 needs a few hundred
MAX_ATTR_LIST = 1 << 20
REF_MASK = (1 << 48) - 1


class VolumeError(Exception):
    pass


def fixup(rec: bytearray) -> bytearray:
    """Check and undo the update sequence that protects multi-sector records."""
    usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
    if (usa_cnt - 1) * 512 != len(rec) or usa_off + 2 * usa_cnt > 510:
        raise VolumeError("implausible fixup array")
    usn = rec[usa_off:usa_off + 2]
    for i in range(1, usa_cnt):
        end = i * 512 - 2
        if rec[end:end + 2] != usn:
            raise VolumeError("record fixup mismatch (torn write?)")
        rec[end:end + 2] = rec[usa_off + 2 * i:usa_off + 2 * i + 2]
    return rec


def parse_runs(data: bytes) -> list[tuple[int, int | None]]:
    """Mapping pairs -> [(length, first cluster or None if sparse)]."""
    runs, pos, lcn = [], 0, 0
    while pos < len(data) and data[pos]:
        nlen, noff = data[pos] & 0x0F, data[pos] >> 4
        body = data[pos + 1:pos + 1 + nlen + noff]
        if not 1 <= nlen <= 8 or noff > 8 or len(body) != nlen + noff:
            raise VolumeError("bad data run")
        length = int.from_bytes(body[:nlen], "little")
        if not length or len(runs) >= MAX_RUNS:
            raise VolumeError("bad data run")
        if noff:
            lcn += int.from_bytes(body[nlen:], "little", signed=True)
            if lcn < 0:
                raise VolumeError("bad data run")
            runs.append((length, lcn))
        else:
            runs.append((length, None))
        pos += 1 + nlen + noff
    return runs


class Attr:
    """One attribute (or one extent of it) inside an MFT record."""

    def __init__(self, rec: bytes, off: int, length: int):
        self.raw = rec[off:off + length]
        self.type = struct.unpack_from("<I", self.raw, 0)[0]
        self.nonresident = bool(self.raw[8])
        nlen, noff = self.raw[9], struct.unpack_from("<H", self.raw, 0x0A)[0]
        self.name = self.raw[noff:noff + 2 * nlen].decode("utf-16-le", "replace")
        self.flags = struct.unpack_from("<H", self.raw, 0x0C)[0]
        self.first_vcn = struct.unpack_from("<Q", self.raw, 0x10)[0] if self.nonresident else 0

    def value(self) -> bytes:
        size, off = struct.unpack_from("<IH", self.raw, 0x10)
        if off + size > len(self.raw):
            raise VolumeError("resident attribute runs past its record")
        return bytes(self.raw[off:off + size])

    def runs(self) -> list[tuple[int, int | None]]:
        return parse_runs(self.raw[struct.unpack_from("<H", self.raw, 0x20)[0]:])

    def sizes(self) -> tuple[int, int]:
        """(data size, initialised size)"""
        return struct.unpack_from("<QQ", self.raw, 0x30)


def _checked(fn):
    """Anything a damaged volume can trip over comes out as VolumeError."""
    def wrapper(*args, **kw):
        try:
            return fn(*args, **kw)
        except (struct.error, IndexError, ValueError, OverflowError) as e:
            raise VolumeError(f"damaged NTFS structure ({e})") from e
    wrapper.__name__, wrapper.__doc__ = fn.__name__, fn.__doc__
    return wrapper


class NtfsReader:
    """with NtfsReader("/dev/sda3") as v: v.dirty(), v.label(), v.find(...)"""

    def __init__(self, device: str | Path):
        self.f = open(device, "rb")
        try:
            self._boot()
        except BaseException:
            self.f.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.f.close()

    @_checked
    def _boot(self) -> None:
        boot = self.f.read(512)
        if boot[3:11] != b"NTFS    ":
            raise VolumeError("not an NTFS boot sector")
        bps, spc = struct.unpack_from("<HB", boot, 0x0B)
        spc = 1 << (256 - spc) if spc > 0x80 else spc
        self.cluster = bps * spc
        cpr = struct.unpack_from("<b", boot, 0x40)[0]
        self.rec_size = 1 << -cpr if cpr < 0 else cpr * self.cluster
        if bps not in (512, 1024, 2048, 4096) or not 0 < self.cluster <= 2 << 20 \
                or self.rec_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            raise VolumeError("implausible NTFS geometry")
        self.mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
        self._mft_runs: list[tuple[int, int | None]] | None = None

    # --- raw reads -----------------------------------------------------------

    def _read_at(self, offset: int, size: int) -> bytes:
        self.f.seek(offset)
        data = self.f.read(size)
        if len(data) != size:
            raise VolumeError("read past the end of the volume")
        return data

    def _read_runs(self, runs, offset: int, size: int) -> bytes:
        """size bytes at a byte offset inside a nonresident attribute."""
        out, start = b"", 0
        for length, lcn in runs:
            end = start + length * self.cluster
            if offset < end:
                n = min(size - len(out), end - offset)
                out += bytes(n) if lcn is None else \
                    self._read_at(lcn * self.cluster + offset - start, n)
                offset += n
                if len(out) == size:
                    return out
            start = end
        raise VolumeError("read past the end of an attribute")

    # --- MFT records ---------------------------------------------------------

    def _record(self, number: int, seq: int | None = None) -> bytearray:
        pos = number * self.rec_size
        if number < 16:        # the system files are always at the start of the MFT
            data = self._read_at(self.mft_lcn * self.cluster + pos, self.rec_size)
        else:
            if self._mft_runs is None:
                self._mft_runs = self._load_mft_runs()
            data = self._read_runs(self._mft_runs, pos, self.rec_size)
        if data[:4] != b"FILE":
            raise VolumeError(f"MFT record {number} not found")
        rec = fixup(bytearray(data))
        if not struct.unpack_from("<H", rec, 0x16)[0] & 1:
            raise VolumeError(f"MFT record {number} is not in use")
        if seq and struct.unpack_from("<H", rec, 0x10)[0] != seq:
            raise VolumeError(f"MFT record {number} was reused")
        return rec

    def _load_mft_runs(self):
        # $MFT's own extents can sit in other MFT records. Those are found with
        # the extents known so far, so add them one at a time.
        rec = self._record(MFT)
        attrs = list(self._own_attrs(rec))
        self._mft_runs = next((a.runs() for a in attrs if a.type == DATA and not a.name), None)
        if not self._mft_runs:
            raise VolumeError("$MFT has no data runs")
        for atype, name, vcn, ref in self._attr_list(attrs):
            if atype == DATA and not name and vcn:
                ext = self._record(ref & REF_MASK, ref >> 48)
                a = next((a for a in self._own_attrs(ext)
                          if a.type == DATA and not a.name and a.first_vcn == vcn), None)
                if a is None or vcn != sum(n for n, _ in self._mft_runs):
                    raise VolumeError("$MFT extents don't line up")
                self._mft_runs += a.runs()
        return self._mft_runs

    @staticmethod
    def _own_attrs(rec: bytearray):
        off = struct.unpack_from("<H", rec, 0x14)[0]
        while off + 8 <= len(rec):
            atype, alen = struct.unpack_from("<II", rec, off)
            if atype == 0xFFFFFFFF:
                return
            if alen < 24 or off + alen > len(rec):
                raise VolumeError("bad attribute length")
            yield Attr(rec, off, alen)
            off += alen

    def _attr_list(self, attrs: list[Attr]):
        """Entries of $ATTRIBUTE_LIST: (type, name, first vcn, record ref)."""
        al = next((a for a in attrs if a.type == ATTR_LIST), None)
        if al is None:
            return
        if al.nonresident:
            size = al.sizes()[0]
            if size > MAX_ATTR_LIST:
                raise VolumeError("attribute list too large")
            data = self._read_runs(al.runs(), 0, size)
        else:
            data = al.value()
        pos = 0
        while pos + 26 <= len(data):
            atype, elen, nlen, noff, vcn, ref = struct.unpack_from("<IHBBQQ", data, pos)
            if elen < 26:
                raise VolumeError("bad attribute list entry")
            yield atype, data[pos + noff:pos + noff + 2 * nlen].decode("utf-16-le", "replace"), vcn, ref
            pos += elen

    def _attrs(self, number: int, seq: int | None, atype: int, name: str = "") -> list[Attr]:
        """Every extent of one attribute, in order, following the attribute list."""
        own = list(self._own_attrs(self._record(number, seq)))
        found = [a for a in own if a.type == atype and a.name == name]
        seen = {number}
        for t, n, _, ref in self._attr_list(own):
            rec_no = ref & REF_MASK
            if t == atype and n == name and rec_no not in seen:
                seen.add(rec_no)
                found += [a for a in self._own_attrs(self._record(rec_no, ref >> 48))
                          if a.type == atype and a.name == name]
        return sorted(found, key=lambda a: a.first_vcn)

    # --- directories ---------------------------------------------------------

    @staticmethod
    def _entries(buf: bytes, header: int):
        """(file ref or None, name, child vcn or None) for one index node."""
        first, total = struct.unpack_from("<II", buf, header)
        pos, end = header + first, header + total
        if end > len(buf):
            raise VolumeError("index node runs past its block")
        while pos + 16 <= end:
            ref, elen, clen, flags = struct.unpack_from("<QHHH", buf, pos)
            if elen < 16 or pos + elen > end:
                raise VolumeError("bad index entry")
            child = struct.unpack_from("<Q", buf, pos + elen - 8)[0] if flags & 1 else None
            if flags & 2:
                yield None, "", child
                return
            if clen < 0x42:
                raise VolumeError("bad index entry")
            nlen = buf[pos + 16 + 0x40]
            yield ref, buf[pos + 16 + 0x42:pos + 16 + 0x42 + 2 * nlen].decode("utf-16-le", "replace"), child
            pos += elen
        raise VolumeError("index node has no end entry")

    def _lookup(self, number: int, seq: int | None, name: str) -> int | None:
        """File ref of `name` (case-insensitive) in a directory, or None.
        Follows the tree from its root, so entries in freed index blocks
        (deleted files) are never seen."""
        roots = self._attrs(number, seq, INDEX_ROOT, "$I30")
        if not roots:
            raise VolumeError(f"MFT record {number} is not a directory")
        root = roots[0].value()
        block = struct.unpack_from("<I", root, 8)[0]
        if block not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            raise VolumeError("implausible index block size")
        unit = self.cluster if block >= self.cluster else 512
        alloc = None
        want, seen, todo = name.casefold(), set(), [(root, 0x10)]
        while todo:
            buf, header = todo.pop()
            for ref, entry, child in self._entries(buf, header):
                if ref is not None and entry.casefold() == want:
                    return ref
                if child is None:
                    continue
                if child in seen or len(seen) >= MAX_INDEX_BLOCKS:
                    raise VolumeError("directory index loops or is too large")
                seen.add(child)
                if alloc is None:
                    alloc = [r for a in self._attrs(number, seq, INDEX_ALLOCATION, "$I30")
                             for r in a.runs()]
                node = self._read_runs(alloc, child * unit, block)
                if node[:4] != b"INDX":
                    raise VolumeError("index block not found")
                todo.append((bytes(fixup(bytearray(node))), 0x18))
        return None

    # --- questions -----------------------------------------------------------

    def dirty(self) -> bool:
        return bool(self.dirty_reasons())

    def dirty_reasons(self) -> list[str]:
        """Why the volume wasn't closed cleanly; empty if it was.

        Both signs are needed. After a power cut the dirty flag is often still
        clear and only the journal shows it: whoever replays the journal next
        sets the flag."""
        out = []
        if self.dirty_flag():
            out.append("dirty flag set")
        if not self.journal_closed():
            out.append("journal still open")
        return out

    @_checked
    def dirty_flag(self) -> bool:
        for a in self._own_attrs(self._record(VOLUME)):
            if a.type == VOLUME_INFORMATION and not a.nonresident:
                return bool(struct.unpack_from("<H", a.value(), 0x0A)[0] & NTFS_VOLUME_DIRTY)
        raise VolumeError("$VOLUME_INFORMATION not found")

    @_checked
    def journal_closed(self) -> bool:
        """False if $LogFile may hold changes that were never applied.

        $LogFile starts with two copies of a restart page; the one with the
        higher sequence number is current. The volume is clean if no client has
        the log open or the clean flag is set (the same rule ntfs-3g uses).
        Linux drivers fill the log with 0xFF, which also counts as clean."""
        ext = self._attrs(LOGFILE, None, DATA)
        if not ext or not ext[0].nonresident or ext[0].first_vcn:
            raise VolumeError("$LogFile has no data")
        runs, size = [r for a in ext for r in a.runs()], ext[0].sizes()[0]
        first = self._read_runs(runs, 0, 512)
        if first[:4] == b"\xff" * 4:
            if self._read_runs(runs, 4096, 4) != b"\xff" * 4:
                raise VolumeError("$LogFile is damaged")
            return True
        page_size = struct.unpack_from("<I", first, 0x10)[0]
        if page_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) \
                or size < 2 * page_size:
            raise VolumeError("implausible $LogFile page size")
        copies = []
        for pos in (0, page_size):
            # A damaged copy might have been the newer one, so it's an error, not skipped.
            page = bytearray(self._read_runs(runs, pos, page_size))
            if page[:4] not in (b"RSTR", b"CHKD"):
                raise VolumeError("$LogFile restart page is damaged")
            area = struct.unpack_from("<H", fixup(page), 0x18)[0]
            lsn, _, _, in_use, flags = struct.unpack_from("<QHHHH", page, area)
            if page[:4] == b"CHKD":
                lsn = struct.unpack_from("<Q", page, 8)[0]
            copies.append((lsn, in_use == 0xFFFF or bool(flags & 0x0002)))
        newest = max(lsn for lsn, _ in copies)
        return all(closed for lsn, closed in copies if lsn == newest)

    @_checked
    def label(self) -> str:
        for a in self._own_attrs(self._record(VOLUME)):
            if a.type == VOLUME_NAME and not a.nonresident:
                return a.value().decode("utf-16-le", "replace")
        return ""

    @_checked
    def find(self, *parts: str) -> int | None:
        """File ref for a path from the root, or None if any part is missing.
        A part that isn't a directory (a link, say) raises VolumeError."""
        ref = ROOT
        for part in parts:
            ref = self._lookup(ref & REF_MASK, ref >> 48 or None, part)
            if ref is None:
                return None
        return ref

    @_checked
    def head(self, ref: int, size: int) -> bytes:
        """Up to `size` bytes from the start of a file."""
        ext = self._attrs(ref & REF_MASK, ref >> 48 or None, DATA)
        if not ext or ext[0].first_vcn:
            raise VolumeError("file has no data attribute")
        if not ext[0].nonresident:
            return ext[0].value()[:size]
        if ext[0].flags & 0x40FF:
            raise VolumeError("file is compressed or encrypted")
        total, initialised = ext[0].sizes()
        size = min(size, total)
        n = min(size, initialised)     # past this the disk holds old data, Windows reads zeros
        data = self._read_runs([r for a in ext for r in a.runs()], 0, n) if n else b""
        return data + bytes(size - n)
