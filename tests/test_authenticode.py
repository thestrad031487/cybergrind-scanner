"""Authenticode tests.

Everything here is built from scratch: a minimal PE file, test CAs, and
hand-encoded PKCS#7, so no Microsoft binaries need to live in the repo. A
second set runs against real files copied from a Windows install into
samples/vm107-signed/ (gitignored) and is skipped when they're absent.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cgscan import authenticode as A
from cgscan.checks.signature_check import SignatureCheck
from cgscan.core import Property, ScanResult, Verdict

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "vm107-signed"

# ---------------------------------------------------------------- DER helpers


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def set_(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def oid(dotted: str) -> bytes:
    p = [int(x) for x in dotted.split(".")]
    out = bytes([p[0] * 40 + p[1]])
    for v in p[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, out)


def integer(n: int) -> bytes:
    return tlv(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


NULL = b"\x05\x00"
SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"), NULL)

# ---------------------------------------------------------------- test PKI


def _name(cn: str, org: str | None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


def make_cert(cn, org=None, issuer=None, issuer_key=None, ca=False,
              days=(-30, 365)):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    subject = _name(cn, org)
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=days[0]))
         .not_valid_after(now + dt.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    cert = b.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root, root_key = make_cert("Test Root", "Microsoft Corporation", ca=True)
    pca, pca_key = make_cert("Test Code Signing PCA", "Microsoft Corporation",
                             root, root_key, ca=True)
    folder = tmp_path_factory.mktemp("roots")
    pem = folder / "roots.pem"
    pem.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    store = A.RootStore(pem, {root.fingerprint(hashes.SHA256()).hex()})
    return {"root": root, "root_key": root_key, "pca": pca, "pca_key": pca_key,
            "store": store, "pem": pem}


def leaf(pki, cn="Microsoft Windows", org="Microsoft Corporation"):
    return make_cert(cn, org, pki["pca"], pki["pca_key"])

# ---------------------------------------------------------------- signing


def build_pe(body: bytes = b"") -> bytes:
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 108, 16)
    data = bytes(dos) + b"PE\0\0" + coff + bytes(opt)
    data += body or bytes(range(256)) * 16
    return data + b"\0" * (-len(data) % 8)


def _issuer_serial(cert):
    tbs = A.Node(der(cert)).children()[0].children()
    return tbs[3].raw, tbs[1].raw     # v3 cert: [0] version first


def signed_data(content_type: str, content: bytes, signer, key, chain) -> bytes:
    inner = A.Node(content).content
    attrs = (seq(oid("1.2.840.113549.1.9.3"), set_(oid(content_type)))
             + seq(oid("1.2.840.113549.1.9.4"),
                   set_(tlv(0x04, hashlib.sha256(inner).digest()))))
    sig = key.sign(tlv(0x31, attrs), ec.ECDSA(hashes.SHA256()))
    issuer_raw, serial_raw = _issuer_serial(signer)
    si = seq(integer(1), seq(issuer_raw, serial_raw), SHA256, tlv(0xA0, attrs),
             seq(oid("1.2.840.10045.4.3.2")), tlv(0x04, sig))
    sd = seq(integer(1), set_(SHA256), seq(oid(content_type), tlv(0xA0, content)),
             tlv(0xA0, b"".join(der(c) for c in [signer, *chain])), set_(si))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, sd))


def spc(digest: bytes) -> bytes:
    return seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(SHA256, tlv(0x04, digest)))


def sign_pe(pe: bytes, signer, key, chain) -> bytes:
    digest = A.authenticode_digests(pe, A.pe_layout(pe))["sha256"]
    blob = signed_data("1.3.6.1.4.1.311.2.1.4", spc(digest), signer, key, chain)
    entry = struct.pack("<IHH", 8 + len(blob), 0x0200, 2) + blob
    entry += b"\0" * (-len(entry) % 8)
    out = bytearray(pe + entry)
    secdir = A.pe_layout(pe).secdir_off
    struct.pack_into("<II", out, secdir, len(pe), len(entry))
    return bytes(out)


def catalog(digests: list[bytes], signer, key, chain) -> bytes:
    subjects = [seq(tlv(0x04, d[:20]),
                    set_(seq(oid("1.3.6.1.4.1.311.2.1.4"), set_(spc(d)))))
                for d in digests]
    ctl = seq(seq(oid("1.3.6.1.4.1.311.12.1.1")), tlv(0x04, b"test"),
              tlv(0x17, b"261201000000Z"),
              seq(oid("1.3.6.1.4.1.311.12.1.2"), NULL), seq(*subjects))
    return signed_data("1.3.6.1.4.1.311.10.1", ctl, signer, key, chain)


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p

# ---------------------------------------------------------------- tests


def test_trusted_embedded_signature(pki, tmp_path):
    cert, key = leaf(pki)
    p = write(tmp_path, "a.exe", sign_pe(build_pe(), cert, key, [pki["pca"]]))
    r = A.verify_file(p, roots=pki["store"])
    assert (r.status, r.source, r.signer) == ("trusted", "embedded", "Microsoft Windows")


def test_unsigned_pe(pki, tmp_path):
    p = write(tmp_path, "a.exe", build_pe())
    assert A.verify_file(p, roots=pki["store"]).status == "unsigned"


def test_byte_changed_after_signing_is_mismatch(pki, tmp_path):
    cert, key = leaf(pki)
    data = bytearray(sign_pe(build_pe(), cert, key, [pki["pca"]]))
    data[0x200] ^= 1
    p = write(tmp_path, "a.exe", bytes(data))
    assert A.verify_file(p, roots=pki["store"]).status == "mismatch"


def test_checksum_field_is_not_hashed(pki, tmp_path):
    cert, key = leaf(pki)
    data = bytearray(sign_pe(build_pe(), cert, key, [pki["pca"]]))
    struct.pack_into("<I", data, A.pe_layout(data).checksum_off, 0xDEADBEEF)
    p = write(tmp_path, "a.exe", bytes(data))
    assert A.verify_file(p, roots=pki["store"]).status == "trusted"


def test_wrong_key_is_invalid(pki, tmp_path):
    cert, _ = leaf(pki)
    _, other = leaf(pki)
    p = write(tmp_path, "a.exe", sign_pe(build_pe(), cert, other, [pki["pca"]]))
    assert A.verify_file(p, roots=pki["store"]).status == "invalid"


def test_self_made_microsoft_cert_is_fake(pki, tmp_path):
    fake_root, fake_key = make_cert("Microsoft Root Certificate Authority 2010",
                                    "Microsoft Corporation", ca=True)
    cert, key = make_cert("Microsoft Windows", "Microsoft Corporation", fake_root, fake_key)
    p = write(tmp_path, "a.exe", sign_pe(build_pe(), cert, key, [fake_root]))
    assert A.verify_file(p, roots=pki["store"]).status == "fake"


def test_whql_third_party_driver_is_not_trusted_or_fake(pki, tmp_path):
    cert, key = leaf(pki, cn="Microsoft Windows Hardware Compatibility Publisher")
    p = write(tmp_path, "a.sys", sign_pe(build_pe(), cert, key, [pki["pca"]]))
    r = A.verify_file(p, roots=pki["store"])
    assert r.status == "untrusted" and "WHQL" in r.detail


def test_other_publisher_under_trusted_root_is_untrusted(pki, tmp_path):
    cert, key = leaf(pki, cn="Contoso Ltd", org="Contoso Ltd")
    p = write(tmp_path, "a.exe", sign_pe(build_pe(), cert, key, [pki["pca"]]))
    assert A.verify_file(p, roots=pki["store"]).status == "untrusted"


def test_root_file_must_match_pinned_list(pki, tmp_path):
    with pytest.raises(ValueError, match="not in the pinned list"):
        A.RootStore(pki["pem"], {"00" * 32})


def test_bundled_roots_match_pins():
    store = A.RootStore()
    assert len(store.roots) == len(A.MICROSOFT_ROOTS)


@pytest.mark.parametrize("data", [b"", b"MZ", b"MZ" + b"\0" * 100, b"\x7fELF" + b"\0" * 100])
def test_garbage_is_a_format_error(pki, tmp_path, data):
    p = write(tmp_path, "a.bin", data)
    with pytest.raises(A.FormatError):
        A.verify_file(p, roots=pki["store"])


def test_cert_table_pointing_past_eof(pki, tmp_path):
    pe = bytearray(build_pe())
    struct.pack_into("<II", pe, A.pe_layout(pe).secdir_off, len(pe), 0x1000)
    p = write(tmp_path, "a.exe", bytes(pe))
    with pytest.raises(A.FormatError):
        A.verify_file(p, roots=pki["store"])


def test_truncated_signature_blob_is_invalid_not_a_crash(pki, tmp_path):
    cert, key = leaf(pki)
    data = sign_pe(build_pe(), cert, key, [pki["pca"]])
    layout = A.pe_layout(data)
    cut = bytearray(data)
    cut[layout.cert_off + 8 + 40:layout.cert_off + layout.cert_size] = \
        b"\0" * (layout.cert_size - 48)
    p = write(tmp_path, "a.exe", bytes(cut))
    assert A.verify_file(p, roots=pki["store"]).status == "invalid"

# ---------------------------------------------------------------- catalogs


def _volume(tmp_path, cats: dict[str, bytes]) -> Path:
    folder = (tmp_path / "vol" / "windows" / "SYSTEM32" / "catroot"
              / "{f750e6c3-38ee-11d1-85e5-00c04fc295ee}")
    folder.mkdir(parents=True)
    for name, data in cats.items():
        (folder / name).write_bytes(data)
    return tmp_path / "vol"


def test_catalog_signed_file(pki, tmp_path):
    pe = build_pe(b"catalog me" * 100)
    digest = A.authenticode_digests(pe, A.pe_layout(pe))["sha256"]
    cert, key = leaf(pki)
    vol = _volume(tmp_path, {"good.cat": catalog([digest], cert, key, [pki["pca"]])})
    p = write(tmp_path, "b.exe", pe)
    check = SignatureCheck(vol, roots=pki["store"])
    props = check.run(p)
    assert [x.name for x in props] == ["allowlist:authenticode"]
    assert "catalog good.cat" in props[0].detail
    assert check.catalogs.loaded == 1


def test_planted_catalog_is_ignored(pki, tmp_path):
    pe = build_pe(b"evil" * 100)
    digest = A.authenticode_digests(pe, A.pe_layout(pe))["sha256"]
    rogue_root, rogue_key = make_cert("Microsoft Root", "Microsoft Corporation", ca=True)
    cert, key = make_cert("Microsoft Windows", "Microsoft Corporation", rogue_root, rogue_key)
    whql, wkey = leaf(pki, cn="Microsoft Windows Hardware Compatibility Publisher")
    vol = _volume(tmp_path, {"rogue.cat": catalog([digest], cert, key, [rogue_root]),
                             "oem1.cat": catalog([digest], whql, wkey, [pki["pca"]]),
                             "junk.cat": b"not a catalog"})
    check = SignatureCheck(vol, roots=pki["store"])
    assert check.run(write(tmp_path, "c.exe", pe)) == []
    assert (check.catalogs.loaded, check.catalogs.rejected) == (0, 3)


def test_catalog_hit_overrides_broken_embedded_signature(pki, tmp_path):
    cert, key = leaf(pki)
    signed = bytearray(sign_pe(build_pe(), cert, key, [pki["pca"]]))
    signed[0x200] ^= 1                      # embedded sig now mismatches
    digest = A.authenticode_digests(signed, A.pe_layout(signed))["sha256"]
    vol = _volume(tmp_path, {"x.cat": catalog([digest], cert, key, [pki["pca"]])})
    check = SignatureCheck(vol, roots=pki["store"])
    assert [x.name for x in check.run(write(tmp_path, "d.exe", bytes(signed)))] == \
        ["allowlist:authenticode"]

# ---------------------------------------------------------------- the check


def test_check_properties(pki, tmp_path):
    check = SignatureCheck(None, roots=pki["store"])
    cert, key = leaf(pki)
    good = sign_pe(build_pe(), cert, key, [pki["pca"]])
    bad = bytearray(good)
    bad[0x200] ^= 1
    assert check.run(write(tmp_path, "t.exe", good))[0].name == "allowlist:authenticode"
    m = check.run(write(tmp_path, "m.exe", bytes(bad)))
    assert (m[0].name, m[0].weight) == ("signature:mismatch", Verdict.SUSPICIOUS)
    assert check.run(write(tmp_path, "n.txt", b"hello")) == []
    assert check.run(write(tmp_path, "u.exe", build_pe())) == []


def test_trusted_signature_never_hides_malware():
    r = ScanResult(Path("x.exe"))
    r.add(Property("allowlist:authenticode", Verdict.CLEAN))
    r.add(Property("yara:Something", Verdict.SUSPICIOUS))
    assert r.verdict == Verdict.CLEAN
    r.add(Property("hash:MalwareBazaar", Verdict.MALWARE))
    assert r.verdict == Verdict.MALWARE

# ---------------------------------------------------------------- real files

real = pytest.mark.skipif(not SAMPLES.is_dir(), reason="samples/vm107-signed not present")


@real
@pytest.mark.parametrize("rel,source", [
    ("Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "embedded"),
    ("Windows/System32/ntdll.dll", "embedded"),
    ("Windows/System32/cmd.exe", "catalog"),
    ("Windows/System32/userinit.exe", "catalog"),
])
def test_real_windows_files(rel, source):
    check = _real_check()
    props = check.run(SAMPLES / rel)
    assert props and props[0].name == "allowlist:authenticode", props
    assert source in props[0].detail


@real
def test_real_whql_catalog_is_rejected():
    idx = _real_check().catalogs
    assert idx.loaded > 1000
    assert all(r.source != "catalog:oem1.cat" for r in idx.index.values())


_REAL: SignatureCheck | None = None


def _real_check() -> SignatureCheck:
    global _REAL
    if _REAL is None:
        _REAL = SignatureCheck(SAMPLES)
    return _REAL


def test_describe(pki, tmp_path):
    check = SignatureCheck(None, roots=pki["store"])
    cert, key = leaf(pki)
    good = sign_pe(build_pe(), cert, key, [pki["pca"]])
    bad = bytearray(good)
    bad[0x200] ^= 1
    other, okey = leaf(pki, cn="Contoso Ltd", org="Contoso Ltd")
    d = check.describe(write(tmp_path, "g.exe", good))
    assert d["status"] == "microsoft" and d["signer"] == "Microsoft Windows" and "embedded" in d["how"]
    assert check.describe(write(tmp_path, "b.exe", bytes(bad)))["status"] == "mismatch"
    assert check.describe(write(tmp_path, "u.exe", build_pe()))["status"] == "unsigned"
    o = check.describe(write(tmp_path, "o.exe", sign_pe(build_pe(), other, okey, [pki["pca"]])))
    assert o["status"] == "other" and o["signer"] == "Contoso Ltd"
    assert check.describe(write(tmp_path, "t.txt", b"hello")) is None


def test_huge_cert_table_claim_is_refused(pki, tmp_path):
    pe = bytearray(build_pe())
    secdir = A.pe_layout(pe).secdir_off
    big = A.MAX_CERT_TABLE + 8
    struct.pack_into("<II", pe, secdir, len(pe), big)
    p = tmp_path / "a.exe"
    with open(p, "wb") as fh:
        fh.write(pe)
        fh.truncate(len(pe) + big)          # sparse: claim is "inside" the file
    with pytest.raises(A.FormatError, match="implausibly large"):
        A.verify_file(p, roots=pki["store"])


def test_file_digests_match_in_memory_digests(pki):
    import io
    cert, key = leaf(pki)
    data = sign_pe(build_pe(bytes(range(256)) * 5000), cert, key, [pki["pca"]]) + b"tail" * 1000
    layout = A.pe_layout(data)
    assert A._file_digests(io.BytesIO(data), layout, len(data), chunk=4096) == \
        A.authenticode_digests(data, layout)
