"""The read-only NTFS reader and the `volumes` command. Images are forged here
so the tests need neither root nor NTFS tools; the reader was also checked by
hand against volumes written by ntfs-3g (large and fragmented)."""
from __future__ import annotations

import json
import struct

import pytest

from cgscan import volumes as vm
from cgscan.ntfs import NtfsReader, VolumeError, parse_runs
from cgscan.offline import read_ntfs_dirty

CL, REC, MFT_LCN = 4096, 1024, 4


def _pad(b, n=8):
    return b + bytes(-len(b) % n)


def resident(atype, value, name=""):
    nm = name.encode("utf-16-le")
    voff = len(_pad(bytes(24) + nm))
    body = _pad(_pad(struct.pack("<IIBBHHHIHH", atype, 0, 0, len(name), 24, 0, 0,
                                 len(value), voff, 0) + nm) + value)
    return body[:4] + struct.pack("<I", len(body)) + body[8:]


def nonresident(atype, runs, size, init=None, name="", first_vcn=0, flags=0):
    nm = name.encode("utf-16-le")
    pairs, prev = b"", 0
    for length, lcn in runs:
        pairs += b"\x44" + struct.pack("<Ii", length, lcn - prev)
        prev = lcn
    roff = len(_pad(bytes(64) + nm))
    body = _pad(_pad(struct.pack("<IIBBHHHQQHHIQQQ", atype, 0, 1, len(name), 64, flags, 0, first_vcn,
                                 first_vcn + sum(n for n, _ in runs) - 1, roff, 0, 0, size, size,
                                 size if init is None else init) + nm) + pairs + b"\0")
    return body[:4] + struct.pack("<I", len(body)) + body[8:]


def _protect(b, usa_off):
    b = bytearray(b)
    n = len(b) // 512
    struct.pack_into("<HH", b, 4, usa_off, n + 1)
    b[usa_off:usa_off + 2] = b"\x07\x00"
    for i in range(1, n + 1):
        b[usa_off + 2 * i:usa_off + 2 * i + 2] = b[i * 512 - 2:i * 512]
        b[i * 512 - 2:i * 512] = b"\x07\x00"
    return bytes(b)


def record(*attrs, seq=1, in_use=True):
    head = bytearray(0x38)
    head[:4] = b"FILE"
    struct.pack_into("<HHHH", head, 0x10, seq, 1, 0x38, int(in_use))
    body = bytes(head) + b"".join(attrs) + b"\xff\xff\xff\xff"
    assert len(body) < REC - 8
    return _protect(body.ljust(REC, b"\0"), 0x30)


def ref(n, seq=1):
    return n | seq << 48


def entry(name, target, child=None):
    content = bytes(0x40) + bytes([len(name), 1]) + name.encode("utf-16-le")
    body = _pad(bytes(16) + content) + (struct.pack("<Q", child) if child is not None else b"")
    return struct.pack("<QHHHH", target, len(body), len(content), child is not None, 0) + body[16:]


def last(child=None):
    tail = struct.pack("<Q", child) if child is not None else b""
    return struct.pack("<QHHHH", 0, 16 + len(tail), 0, 2 | (child is not None), 0) + tail


def node(*entries):
    data = b"".join(entries)
    return struct.pack("<IIII", 16, 16 + len(data), 16 + len(data), 0) + data


def index_root(*entries):
    return resident(0x90, struct.pack("<IIII", 0x30, 1, CL, 1) + node(*entries), "$I30")


def index_block(vcn, *entries):
    data = b"".join(entries)
    b = bytearray(CL)
    b[:4] = b"INDX"
    struct.pack_into("<Q", b, 0x10, vcn)
    struct.pack_into("<IIII", b, 0x18, 0x28, 0x28 + len(data), CL - 0x18, 0)
    b[0x40:0x40 + len(data)] = data
    return _protect(b, 0x28)


def restart_page(*, lsn=100, in_use=0, flags=0, magic=b"RSTR", chkdsk_lsn=0):
    b = bytearray(CL)
    b[:4] = magic
    struct.pack_into("<QIIHHH", b, 8, chkdsk_lsn, CL, CL, 0x30, 1, 1)
    struct.pack_into("<QHHHH", b, 0x30, lsn, 1, 0xFFFF, in_use, flags)
    return _protect(b, 0x1E)


CLOSED = restart_page(flags=2)
OPEN = restart_page(lsn=101)


def forge(path, *, log=CLOSED + CLOSED, dirty=False, windows=True, hiber=b"HIBR", hiber_attrs=None, extra=None, clusters=None):
    """MFT at cluster 4 (32 records), file data from cluster 20."""
    recs = {
        0: record(nonresident(0x80, [(8, MFT_LCN)], 32 * REC)),
        2: record(nonresident(0x80, [(3, 56)], 3 * CL)),
        3: record(resident(0x60, "Disk\x1b[31m".encode("utf-16-le")),
                  resident(0x70, bytes(8) + bytes([3, 1]) + struct.pack("<H", int(dirty)))),
        # hiberfil.sys sits in an index block, Windows in the root node
        5: record(index_root(entry("Windows", ref(20)), last(child=0)) if windows
                  else index_root(last(child=0)),
                  nonresident(0xA0, [(1, 20)], CL, name="$I30")),
        20: record(index_root(entry("System32", ref(21)), last())),
        21: record(index_root(entry("config", ref(22)), last())),
        22: record(index_root(entry("SOFTWARE", ref(23)), last())),
        23: record(resident(0x80, b"regf")),
        24: record(*(hiber_attrs or [nonresident(0x80, [(1, 21)], CL)])),
        **(extra or {}),
    }
    img = bytearray(64 * CL)
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<HB", boot, 0x0B, 512, CL // 512)
    struct.pack_into("<Q", boot, 0x30, MFT_LCN)
    struct.pack_into("<b", boot, 0x40, -10)
    img[:512] = boot
    for n, r in recs.items():
        img[MFT_LCN * CL + n * REC:MFT_LCN * CL + (n + 1) * REC] = r
    names = [entry("hiberfil.sys", ref(24))] if hiber is not None else []
    img[20 * CL:21 * CL] = index_block(0, *names, last())
    img[21 * CL:21 * CL + len(hiber or b"")] = hiber or b""
    img[56 * CL:59 * CL] = log.ljust(3 * CL, b"\xff")
    for c, data in (clusters or {}).items():
        img[c * CL:c * CL + len(data)] = data
    path.write_bytes(img)
    return path


def status(img):
    v = vm.inspect(img)
    return vm.assess(v)[0], v


def test_states(tmp_path):
    img = tmp_path / "v.img"
    s, v = status(forge(img, hiber=None))
    assert s == "ready" and v["windows"] and v["dirty"] is False and v["hibernated"] is False
    assert status(forge(img, hiber=b"\0\0\0\0"))[0] == "ready", "file exists but holds no image"
    s, v = status(forge(img))
    assert s == "scan-only" and v["hibernated"] is True
    s, v = status(forge(img, hiber=None, dirty=True))
    assert s == "scan-only" and v["dirty"] is True
    s, v = status(forge(img, windows=False, hiber=None))
    assert s == "data" and v["windows"] is False and not v["problems"]


def test_open_journal_is_dirty_even_with_the_flag_clear(tmp_path):
    """What a power cut really leaves behind (found on a real Windows disk)."""
    img = tmp_path / "v.img"
    s, v = status(forge(img, hiber=None, log=OPEN + CLOSED))
    assert s == "scan-only" and v["dirty_why"] == ["journal still open"]
    assert read_ntfs_dirty(img) is True, "the write gate uses the same check"
    assert status(forge(img, hiber=None, log=CLOSED + OPEN))[0] == "scan-only", "second page is newer"
    newer = restart_page(lsn=102, flags=2)
    for log in (OPEN + newer, b"", restart_page(in_use=0xFFFF) * 2,
                OPEN + restart_page(magic=b"CHKD", chkdsk_lsn=200, flags=2)):
        assert status(forge(img, hiber=None, log=log))[0] == "ready"
    s, v = status(forge(img, hiber=None, dirty=True, log=OPEN * 2))
    assert v["dirty_why"] == ["dirty flag set", "journal still open"]


@pytest.mark.parametrize("log", [bytes(3 * CL), b"RCRD" * CL, b"junk" * CL,
                                 CLOSED[:510] + b"\0\0" + CLOSED[512:] + CLOSED,
                                 CLOSED + CLOSED[:-2] + b"\0\0",
                                 b"XXXX" + OPEN[4:] + CLOSED, CLOSED + b"XXXX" + OPEN[4:],
                                 b"\xff" * CL + OPEN])
def test_unreadable_journal_is_never_ready(tmp_path, log):
    s, v = status(forge(tmp_path / "v.img", hiber=None, log=log))
    assert s == "scan-only" and v["dirty"] is None and v["problems"]


def test_stale_bytes_past_initialised_size_are_not_hibernation(tmp_path):
    img = forge(tmp_path / "v.img", hiber_attrs=[nonresident(0x80, [(1, 21)], CL, init=0)])
    assert status(img)[0] == "ready"


def _list_entry(atype, vcn, target):
    return struct.pack("<IHBBQQH", atype, 32, 0, 26, vcn, target, 0).ljust(32, b"\0")


def test_attribute_list(tmp_path):
    """A fragmented hiberfil.sys keeps its data runs in other MFT records."""
    al = _list_entry(0x80, 0, ref(25)) + _list_entry(0x80, 1, ref(26))
    exts = {25: record(nonresident(0x80, [(1, 21)], 2 * CL)),
            26: record(nonresident(0x80, [(1, 30)], 0, first_vcn=1))}
    img = tmp_path / "v.img"
    for attr, clusters in ((resident(0x20, al), {}),
                           (nonresident(0x20, [(1, 40)], len(al)), {40: al})):
        forge(img, hiber_attrs=[attr], extra=exts, clusters={30: b"second", **clusters})
        assert status(img)[1]["hibernated"] is True
        with NtfsReader(img) as r:
            assert r.head(r.find("HIBERFIL.SYS"), CL + 6)[-6:] == b"second"


def test_fragmented_mft(tmp_path):
    """$MFT's second extent is described by a record in its first extent."""
    al = _list_entry(0x80, 0, ref(0)) + _list_entry(0x80, 5, ref(16))
    img = forge(tmp_path / "v.img", extra={
        0: record(resident(0x20, al), nonresident(0x80, [(5, MFT_LCN)], 32 * REC)),
        16: record(nonresident(0x80, [(3, 50)], 0, first_vcn=5))})
    data = bytearray(img.read_bytes())         # move records 20+ to the second extent
    start = (MFT_LCN + 5) * CL
    data[50 * CL:53 * CL] = data[start:start + 3 * CL]
    data[start:start + 3 * CL] = bytes(3 * CL)
    img.write_bytes(data)
    assert status(img)[1]["windows"] is True


@pytest.mark.parametrize("bad", [
    {"hiber_attrs": [nonresident(0x80, [(1, 9999)], CL)]},            # past the end
    {"extra": {24: record(resident(0x80, b"HIBR"), seq=2)}},          # record reused
    {"extra": {24: record(resident(0x80, b"HIBR"), in_use=False)}},   # record freed
    {"clusters": {20: bytes(CL)}},                                    # index block wiped
    {"clusters": {20: index_block(0, last(child=0))}},                # index loops
    {"clusters": {20: index_block(0)}},                               # index cut short
])
def test_damage_is_never_ready(tmp_path, bad):
    s, v = status(forge(tmp_path / "v.img", **bad))
    assert s in ("scan-only", "unknown") and v["hibernated"] is None and v["problems"]


def test_bad_runs():
    assert parse_runs(b"\x11\x05\x0a\x11\x02\xfe\x01\x03\x00") == [(5, 10), (2, 8), (3, None)]
    for junk in (b"\x11\x05", b"\x10\x05", b"\x11\x05\xff", b"\x11\x00\x01"):
        with pytest.raises(VolumeError):
            parse_runs(junk)


def test_other_partitions(tmp_path):
    p = tmp_path / "p"
    p.write_bytes(b"\xeb\x58\x90-FVE-FS-".ljust(4096, b"\0"))
    assert status(p)[0] == "locked"
    for data in (bytes(4096), b""):
        p.write_bytes(data)
        assert vm.inspect(p) is None


def test_cli(tmp_path, capsys):
    img = forge(tmp_path / "my vol.img", hiber=None)
    before = img.read_bytes()
    assert vm.cli_main([str(img)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("[Windows]") and "\x1b" not in out, "labels can't send escape codes"
    assert f"mount -t ntfs3 -o ro '{img}' /mnt/win" in out
    assert vm.cli_main([str(img), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["volumes"][0]["status"] == "ready"
    assert vm.cli_main([str(tmp_path / "missing"), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["unreadable"]
    assert img.read_bytes() == before


def test_block_devices_skip_partitioned_disks(tmp_path):
    def dev(path, size, devno, **files):
        path.mkdir(parents=True)
        for k, v in {"size": size, "dev": devno, **files}.items():
            (path / k).write_text(f"{v}\n")
    real, cls = tmp_path / "devices", tmp_path / "class"
    cls.mkdir()
    dev(real / "sda", 1000, "8:0", removable=1)
    (real / "sda/device").mkdir()
    (real / "sda/device/model").write_text("Test Disk  \n")
    dev(real / "sda/sda1", 400, "8:1", partition=1)
    dev(real / "loop0", 0, "7:0")
    dev(real / "sr0", 900, "11:0")
    dev(real / "dm-0", 100, "253:0")
    (real / "dm-0/dm").mkdir()
    (real / "dm-0/dm/name").write_text("win-unlocked\n")
    for p in ("sda", "sda/sda1", "loop0", "sr0", "dm-0"):
        (cls / p.split("/")[-1]).symlink_to(real / p)
    got = {d["device"]: d for d in vm.block_devices(cls)}
    assert set(got) == {"/dev/sda1", "/dev/mapper/win-unlocked"}
    assert got["/dev/sda1"] == {"device": "/dev/sda1", "size": 400 * 512, "model": "Test Disk",
                                "removable": True, "devno": "8:1"}


def test_mounted_volume_uses_the_write_gate_answer(tmp_path):
    """ntfs3 sets the dirty flag on disk while mounted read-write."""
    img = forge(tmp_path / "v.img", hiber=None, dirty=True)
    info = "36 25 8:3 / /mnt/win rw shared:1 - ntfs3 /dev/sda3 rw,uid=0\n"
    vols, _ = vm.survey([{"device": str(img), "size": 1, "model": "", "removable": False,
                          "devno": "8:3"}], info)
    assert vols[0]["mounted"] == ["/mnt/win"] and vols[0]["status"] == "ready"
