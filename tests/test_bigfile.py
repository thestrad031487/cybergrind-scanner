"""Big files are scanned in bounded pieces instead of skipped."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from cgscan import bigfile
from cgscan.checks.fuzzy_check import FuzzyCheck
from cgscan.checks.yara_check import YaraCheck
from cgscan.cli import build_report, scan_files
from cgscan.core import Verdict

KB = 1024
MARK = b"cgscan-big-file-marker"

RULES = r"""
rule marker { meta: weight = "malware" strings: $m = "cgscan-big-file-marker" condition: $m }
rule small_pe_with_marker {
    meta: weight = "suspicious"
    strings: $m = "cgscan-big-file-marker"
    condition: uint16(0) == 0x5A4D and filesize < 64KB and $m
}
"""


@pytest.fixture
def yara_check(tmp_path, small_chunks):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "t.yar").write_text(RULES)
    # 256 KB counts as big here; pieces are bigfile.CHUNK_MB, so shrink that too
    return YaraCheck(d, big_bytes=256 * KB)


@pytest.fixture
def small_chunks(monkeypatch):
    real = bigfile.windows
    monkeypatch.setattr(bigfile, "windows",
                        lambda path, size, chunk=None: real(path, size, 64 * KB))


def make_pe(payload: bytes = b"", sections: int = 1) -> bytes:
    """Minimal PE: headers, one section holding `payload`."""
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, sections, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    hdr = bytes(dos) + b"PE\0\0" + coff + bytes(opt)
    raw_ptr = 0x400
    body = payload.ljust(0x200, b"\0")
    sec = bytearray(40)
    sec[:8] = b".text\0\0\0"
    struct.pack_into("<II", sec, 16, len(body), raw_ptr)
    hdr += bytes(sec) * sections
    return hdr.ljust(raw_ptr, b"\0") + body


def names(props):
    return sorted(p.name for p in props)


def test_small_file_is_scanned_whole(yara_check, tmp_path):
    p = tmp_path / "s.bin"
    p.write_bytes(b"x" * 1000 + MARK)
    assert names(yara_check.run(p)) == ["yara:marker"]


def test_marker_at_start_and_end_of_big_file(yara_check, tmp_path):
    head = tmp_path / "head.bin"
    head.write_bytes(MARK + b"\0" * (512 * KB))
    tail = tmp_path / "tail.bin"
    tail.write_bytes(b"\0" * (512 * KB) + MARK)
    for p in (head, tail):
        props = yara_check.run(p)
        assert names(props) == ["scan:partial", "yara:marker"], p.name
        assert next(x for x in props if x.name == "scan:partial").weight == Verdict.CLEAN


def test_middle_of_big_file_is_not_searched_and_says_so(yara_check, tmp_path):
    p = tmp_path / "mid.bin"
    p.write_bytes(b"\0" * (256 * KB) + MARK + b"\0" * (256 * KB))
    props = yara_check.run(p)
    assert names(props) == ["scan:partial"]
    assert "TLSH skipped" in props[0].detail


def test_padded_program_is_scanned_at_its_real_size(yara_check, tmp_path):
    pe = make_pe(MARK)
    assert len(pe) < 64 * KB
    p = tmp_path / "padded.exe"
    p.write_bytes(pe + b"\0" * (600 * KB))
    props = yara_check.run(p)
    # filesize < 64KB only holds because the overlay was cut off
    assert "yara:small_pe_with_marker" in names(props)
    assert "program without appended data" in next(
        x.detail for x in props if x.name == "scan:partial")
    # the same rule can't fire on the padded file scanned whole
    whole = YaraCheck(tmp_path / "rules", big_bytes=0).run(p)
    assert "yara:small_pe_with_marker" not in names(whole)


def test_rule_matching_twice_is_reported_once(yara_check, tmp_path):
    p = tmp_path / "both.bin"
    p.write_bytes(MARK + b"\0" * (512 * KB) + MARK)
    assert names(yara_check.run(p)) == ["scan:partial", "yara:marker"]


def test_big_file_threshold_zero_scans_whole(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "t.yar").write_text(RULES)
    p = tmp_path / "mid.bin"
    p.write_bytes(b"\0" * (256 * KB) + MARK + b"\0" * (256 * KB))
    assert names(YaraCheck(d, big_bytes=0).run(p)) == ["yara:marker"]


@pytest.mark.parametrize("data", [
    b"MZ" + b"\0" * 100,                         # e_lfanew 0 -> no PE header
    b"MZ" + b"\0" * 58 + struct.pack("<I", 1 << 30) + b"\0" * 100,
    make_pe()[:0x100],                          # section table cut off
])
def test_broken_pe_headers_fall_back_to_head_and_tail(tmp_path, data, small_chunks):
    p = tmp_path / "x.bin"
    p.write_bytes(data + b"\0" * (300 * KB))
    with open(p, "rb") as fh:
        end = bigfile.pe_image_end(fh, p.stat().st_size)
    assert end is None or end <= p.stat().st_size
    labels = [label for label, _ in bigfile.windows(p, p.stat().st_size)]
    assert labels and labels[-1].startswith("last")


def test_pe_image_end():
    import io
    pe = make_pe(b"abc") + b"overlay" * 100
    assert bigfile.pe_image_end(io.BytesIO(pe), len(pe)) == 0x600


def test_tlsh_skips_big_files(tmp_path):
    kb = tmp_path / "known_bad.tlsh"
    kb.write_text("T1" + "A" * 70 + " test\n")
    p = tmp_path / "big.bin"
    p.write_bytes(bytes(range(256)) * 2048)
    check = FuzzyCheck(kb, big_bytes=256 * KB)
    called = []
    import cgscan.checks.fuzzy_check as fc
    orig = fc.tlsh_of
    fc.tlsh_of = lambda path: called.append(path) or orig(path)
    try:
        assert check.run(p) == []
        assert called == []
    finally:
        fc.tlsh_of = orig


def test_summary_counts_partial_scans(yara_check, tmp_path):
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * (512 * KB))
    small = tmp_path / "small.bin"
    small.write_bytes(b"hello")
    results = scan_files([big, small], [yara_check])
    rep = build_report("t", results, True, "now")
    assert rep["summary"]["partial"] == 1
    assert rep["verdict"] == "Clean"


def test_real_sized_sparse_file(tmp_path):
    """300 MB sparse file with real chunk sizes: bounded reads, both ends hit."""
    d = tmp_path / "rules"
    d.mkdir()
    (d / "t.yar").write_text(RULES)
    p = tmp_path / "huge.bin"
    with open(p, "wb") as fh:
        fh.write(MARK)
        fh.truncate(300 * bigfile.MB)
    check = YaraCheck(d, big_bytes=bigfile.BIG_FILE_MB * bigfile.MB)
    props = check.run(p)
    assert "yara:marker" in names(props)
    note = next(x.detail for x in props if x.name == "scan:partial")
    assert note == ("large file (300 MB): YARA scanned the first 64 MB and the last 64 MB; "
                    "TLSH skipped")
