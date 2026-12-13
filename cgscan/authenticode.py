"""Offline Authenticode verification for Windows PE files.

Two ways a Windows file can be signed:

* embedded: a PKCS#7 signature sits in the PE certificate table;
* catalog: the file carries no signature, and its hash is listed in a signed
  .cat file under Windows\\System32\\CatRoot. Most of System32 works this way.

This module checks both without a network connection: the file's Authenticode
hash against the signed digest, the signer's signature, and the certificate
chain up to a pinned set of Microsoft roots. Revocation can't be checked
offline, so a stolen and later revoked Microsoft certificate would still pass.
That's why the scanner treats a trusted signature like an allowlist hit: it
can quiet weak findings, never a malware verdict.

The ASN.1 here is parsed with a small DER reader instead of a CMS library.
Only `cryptography` is needed, for X.509 parsing and signature maths.
"""
from __future__ import annotations

import hashlib
import os
import struct
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

ROOTS_FILE = Path(__file__).resolve().parent / "roots" / "microsoft.pem"

# SHA-256 fingerprints of the roots in ROOTS_FILE. The file is checked against
# this list when loaded, so editing the PEM alone can't widen what's trusted.
MICROSOFT_ROOTS = {
    "f38406e540d7a9d90cb4a9479299640ffb6df9e224ecc7a01c0d9558d8dad77d",  # Root Authority (1997)
    "885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077",  # Root CA (2001)
    "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e",  # Root CA 2010
    "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",  # Root CA 2011
    "caca93b9d23d2b6fa76e8b8471931e0df3ec6f63af3cdbb936c41954a1872326",  # ECC Product Root 2018
    "65af95f4be86847344634282f941b2e605063ef0c8542f014ca088d182109e4f",  # Time Stamp Root 2014
    "3fd4be8baad2f26e1bde06c7584bb720dd1a972d111f5a4999bc44b08fb4960d",  # ECC TS Root 2018
}
# Left out on purpose: Microsoft Identity Verification Root 2020 issues
# "Trusted Signing" certificates to anyone who passes an ID check.

# Microsoft roots also sign third-party drivers that went through WHQL
# (attestation or hardware certification). Malicious drivers have been signed
# that way, so those chains don't count as "signed by Microsoft".
_THIRD_PARTY_MARKERS = ("third party", "hardware compatibility publisher",
                        "attestation")

OID = {
    "1.2.840.113549.1.7.2": "signedData",
    "1.3.6.1.4.1.311.2.1.4": "spcIndirectData",
    "1.3.6.1.4.1.311.10.1": "ctl",
    "1.2.840.113549.1.9.4": "messageDigest",
    "1.2.840.113549.1.9.5": "signingTime",
    "1.2.840.113549.1.9.6": "counterSignature",
    "1.3.6.1.4.1.311.3.3.1": "rfc3161Timestamp",
    "1.3.6.1.4.1.311.2.4.1": "nestedSignature",
    "1.2.840.113549.1.9.16.1.4": "tstInfo",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.840.113549.2.5": "md5",
}
_HASHES = {"sha1": hashes.SHA1, "sha256": hashes.SHA256,
           "sha384": hashes.SHA384, "sha512": hashes.SHA512}


class FormatError(ValueError):
    """The file or signature isn't shaped the way Authenticode requires."""


# --------------------------------------------------------------------------
# Minimal DER reader
# --------------------------------------------------------------------------

_OID_CACHE: dict[bytes, str] = {}


class Node:
    __slots__ = ("buf", "tag", "start", "cstart", "end")

    def __init__(self, buf: bytes, pos: int = 0, limit: int | None = None):
        limit = len(buf) if limit is None else limit
        if pos + 2 > limit:
            raise FormatError("truncated DER")
        self.buf, self.start, self.tag = buf, pos, buf[pos]
        if self.tag & 0x1F == 0x1F:
            raise FormatError("multi-byte DER tags are not used here")
        n = buf[pos + 1]
        pos += 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or k > 4 or pos + k > limit:
                raise FormatError("bad DER length")
            n = int.from_bytes(buf[pos:pos + k], "big")
            pos += k
        if pos + n > limit:
            raise FormatError("DER element runs past its parent")
        self.cstart, self.end = pos, pos + n

    @property
    def raw(self) -> bytes:
        return self.buf[self.start:self.end]

    @property
    def content(self) -> bytes:
        return self.buf[self.cstart:self.end]

    def children(self) -> list["Node"]:
        out, pos = [], self.cstart
        while pos < self.end:
            child = Node(self.buf, pos, self.end)
            out.append(child)
            pos = child.end
        return out

    def oid(self) -> str:
        if self.tag != 0x06:
            raise FormatError("expected an OID")
        b = self.content
        hit = _OID_CACHE.get(b)
        if hit is not None:
            return hit
        if not b:
            raise FormatError("empty OID")
        parts, val = [b[0] // 40 if b[0] < 80 else 2, b[0] % 40 if b[0] < 80 else b[0] - 80], 0
        for byte in b[1:]:
            val = (val << 7) | (byte & 0x7F)
            if not byte & 0x80:
                parts.append(val)
                val = 0
        dotted = ".".join(map(str, parts))
        if len(_OID_CACHE) < 4096:
            _OID_CACHE[b] = dotted
        return dotted

    def integer(self) -> int:
        if self.tag != 0x02:
            raise FormatError("expected an INTEGER")
        return int.from_bytes(self.content, "big", signed=True)


def _name(node: Node) -> str:
    return OID.get(node.oid(), node.oid())


def _algo(node: Node) -> str:
    """AlgorithmIdentifier SEQUENCE -> short hash name."""
    return _name(node.children()[0])


def _parse_time(node: Node) -> datetime:
    s = node.content.decode("ascii").rstrip("Z")
    if "." in s:
        s = s.split(".")[0]
    fmt = "%y%m%d%H%M%S" if node.tag == 0x17 else "%Y%m%d%H%M%S"
    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------
# PE layout and the Authenticode hash
# --------------------------------------------------------------------------

@dataclass
class PELayout:
    checksum_off: int
    secdir_off: int
    cert_off: int
    cert_size: int


MAX_CERT_TABLE = 8 * 1024 * 1024   # real tables are a few KB; refuse silly sizes


def pe_layout(data: bytes, size: int | None = None) -> PELayout:
    """Locate the fields Authenticode skips. `data` must hold at least the
    headers; `size` is the full file size if `data` is only the start."""
    size = len(data) if size is None else size
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise FormatError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise FormatError("missing PE signature")
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        secdir = opt + 128
    elif magic == 0x20B:
        secdir = opt + 144
    else:
        raise FormatError("unknown optional header")
    if secdir + 8 > len(data):
        raise FormatError("truncated optional header")
    ndirs = struct.unpack_from("<I", data, secdir - 4 - 8 * 4)[0]
    cert_off, cert_size = struct.unpack_from("<II", data, secdir)
    if ndirs < 5 or cert_size == 0:
        cert_off = cert_size = 0
    elif cert_off + cert_size > size or cert_off < secdir + 8:
        raise FormatError("certificate table points outside the file")
    elif cert_size > MAX_CERT_TABLE:
        raise FormatError("certificate table is implausibly large")
    return PELayout(opt + 64, secdir, cert_off, cert_size)


def authenticode_digests(data: bytes, layout: PELayout,
                         algos=("sha1", "sha256")) -> dict[str, bytes]:
    """The PE image hash Authenticode signs: the whole file except the
    checksum field, the security directory entry and the certificate table."""
    hs = {a: hashlib.new(a) for a in algos}
    end = layout.cert_off if layout.cert_size else len(data)
    spans = [(0, layout.checksum_off), (layout.checksum_off + 4, layout.secdir_off),
             (layout.secdir_off + 8, end)]
    if layout.cert_size:
        spans.append((layout.cert_off + layout.cert_size, len(data)))
    mv = memoryview(data)
    for a, b in spans:
        for h in hs.values():
            h.update(mv[a:b])
    return {a: h.digest() for a, h in hs.items()}


def _file_digests(fh, layout: PELayout, size: int,
                  algos=("sha1", "sha256"), chunk: int = 1 << 20) -> dict[str, bytes]:
    """authenticode_digests, reading the file in chunks."""
    hs = {a: hashlib.new(a) for a in algos}
    end = layout.cert_off if layout.cert_size else size
    spans = [(0, layout.checksum_off), (layout.checksum_off + 4, layout.secdir_off),
             (layout.secdir_off + 8, end)]
    if layout.cert_size:
        spans.append((layout.cert_off + layout.cert_size, size))
    for a, b in spans:
        fh.seek(a)
        left = b - a
        while left > 0:
            block = fh.read(min(chunk, left))
            if not block:
                raise FormatError("file shrank while reading")
            left -= len(block)
            for h in hs.values():
                h.update(block)
    return {a: h.digest() for a, h in hs.items()}


def embedded_signatures(data: bytes, layout: PELayout) -> list[bytes]:
    """PKCS#7 blobs from the WIN_CERTIFICATE entries (type 2 = PKCS#7)."""
    """WIN_CERTIFICATE entries in data[cert_off:cert_off + cert_size]."""
    out, pos, end = [], layout.cert_off, layout.cert_off + layout.cert_size
    while pos + 8 <= end:
        length, rev, ctype = struct.unpack_from("<IHH", data, pos)
        if length < 8 or pos + length > end:
            break
        if ctype == 2:
            out.append(bytes(data[pos + 8:pos + length]))
        pos += (length + 7) & ~7
    return out


# --------------------------------------------------------------------------
# PKCS#7 SignedData
# --------------------------------------------------------------------------

@dataclass
class SignerInfo:
    issuer_raw: bytes
    serial: int
    digest_algo: str
    signed_attrs: Node | None
    signature: bytes
    unsigned_attrs: Node | None

    def attrs(self, which: Node | None) -> dict[str, list[Node]]:
        out: dict[str, list[Node]] = {}
        if which is None:
            return out
        for a in which.children():
            kids = a.children()
            out.setdefault(_name(kids[0]), []).extend(kids[1].children())
        return out


@dataclass
class SignedData:
    content_type: str
    content: Node            # the inner value (SpcIndirectDataContent / CTL)
    certs: list[x509.Certificate]
    signers: list[SignerInfo]


def parse_signed_data(blob: bytes) -> SignedData:
    ci = Node(blob).children()
    if _name(ci[0]) != "signedData":
        raise FormatError("not PKCS#7 signed data")
    sd = ci[1].children()[0].children()
    idx = 2
    encap = sd[idx].children()
    ctype = _name(encap[0])
    if len(encap) < 2:
        raise FormatError("signed data has no content")
    content = encap[1].children()[0]
    idx += 1
    certs: list[x509.Certificate] = []
    if idx < len(sd) and sd[idx].tag == 0xA0:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for c in sd[idx].children():
                if c.tag == 0x30:
                    try:
                        certs.append(x509.load_der_x509_certificate(c.raw))
                    except Exception:   # noqa: BLE001 - hostile input, skip the cert
                        pass
        idx += 1
    if idx < len(sd) and sd[idx].tag == 0xA1:
        idx += 1
    signers = [_parse_signer(n) for n in sd[idx].children()]
    return SignedData(ctype, content, certs, signers)


def _parse_signer(node: Node) -> SignerInfo:
    k = node.children()
    ias = k[1].children()
    i = 3
    signed = None
    if k[i].tag == 0xA0:
        signed, i = k[i], i + 1
    sig = k[i + 1].content
    unsigned = k[i + 2] if len(k) > i + 2 and k[i + 2].tag == 0xA1 else None
    return SignerInfo(ias[0].raw, ias[1].integer(), _algo(k[2]), signed, sig, unsigned)


def _cert_issuer_serial(cert: x509.Certificate) -> tuple[bytes, int]:
    from cryptography.hazmat.primitives.serialization import Encoding
    tbs = Node(cert.public_bytes(Encoding.DER)).children()[0].children()
    i = 1 if tbs[0].tag == 0xA0 else 0
    return tbs[i + 2].raw, tbs[i].integer()


def _verify_sig(cert: x509.Certificate, sig: bytes, data: bytes, algo: str) -> bool:
    h = _HASHES.get(algo)
    if h is None:
        return False
    key = cert.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), h())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(h()))
        else:
            return False
        return True
    except (InvalidSignature, UnsupportedAlgorithm, ValueError):
        return False


def verify_signer(sd: SignedData, si: SignerInfo,
                  extra_certs: list[x509.Certificate] = ()) -> x509.Certificate | None:
    """Check messageDigest against the content and the signature over the
    signed attributes. Returns the signing certificate if both hold."""
    if si.signed_attrs is None:
        return None
    attrs = si.attrs(si.signed_attrs)
    md = attrs.get("messageDigest")
    h = _HASHES.get(si.digest_algo)
    if not md or h is None:
        return None
    digest = hashlib.new(si.digest_algo, sd.content.content).digest()
    if md[0].content != digest:
        return None
    signed = b"\x31" + si.signed_attrs.raw[1:]
    for cert in list(sd.certs) + list(extra_certs):
        if _cert_issuer_serial(cert) != (si.issuer_raw, si.serial):
            continue
        if _verify_sig(cert, si.signature, signed, si.digest_algo):
            return cert
    return None


def indirect_digest(content: Node) -> tuple[str, bytes]:
    """SpcIndirectDataContent -> (hash algo, PE image digest)."""
    k = content.children()
    di = k[1].children()
    return _algo(di[0]), di[1].content


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

def signing_time(sd: SignedData, si: SignerInfo, roots: "RootStore") -> datetime | None:
    """Time from a verified countersignature (legacy or RFC 3161), or None."""
    un = si.attrs(si.unsigned_attrs)
    for node in un.get("counterSignature", []):
        try:
            cs = _parse_signer(node)
            attrs = cs.attrs(cs.signed_attrs)
            md = attrs.get("messageDigest")
            if not md or md[0].content != hashlib.new(cs.digest_algo, si.signature).digest():
                continue
            signed = b"\x31" + cs.signed_attrs.raw[1:]
            for cert in sd.certs:
                if (_cert_issuer_serial(cert) == (cs.issuer_raw, cs.serial)
                        and _verify_sig(cert, cs.signature, signed, cs.digest_algo)
                        and roots.chain(cert, sd.certs) is not None):
                    t = attrs.get("signingTime")
                    return _parse_time(t[0]) if t else None
        except Exception:   # noqa: BLE001 - unusable timestamp, treat as absent
            continue
    for node in un.get("rfc3161Timestamp", []):
        try:
            ts = parse_signed_data(node.raw)
            if ts.content_type != "tstInfo":
                continue
            tst = Node(ts.content.content)          # OCTET STRING wraps TSTInfo
            k = tst.children()
            imprint = k[2].children()
            if imprint[1].content != hashlib.new(_algo(imprint[0]), si.signature).digest():
                continue
            ts.content = tst                        # messageDigest covers TSTInfo
            for tsi in ts.signers:
                tsi_content = ts.content
                cert = _verify_tst_signer(ts, tsi, tsi_content)
                if cert is not None and roots.chain(cert, ts.certs) is not None:
                    return _parse_time(k[4])
        except Exception:   # noqa: BLE001 - unusable timestamp, treat as absent
            continue
    return None


def _verify_tst_signer(ts: SignedData, si: SignerInfo, tst: Node) -> x509.Certificate | None:
    if si.signed_attrs is None:
        return None
    md = si.attrs(si.signed_attrs).get("messageDigest")
    if not md or md[0].content != hashlib.new(si.digest_algo, tst.raw).digest():
        return None
    signed = b"\x31" + si.signed_attrs.raw[1:]
    for cert in ts.certs:
        if (_cert_issuer_serial(cert) == (si.issuer_raw, si.serial)
                and _verify_sig(cert, si.signature, signed, si.digest_algo)):
            return cert
    return None


# --------------------------------------------------------------------------
# Trust
# --------------------------------------------------------------------------

class RootStore:
    def __init__(self, path: Path = ROOTS_FILE, pinned: set[str] = MICROSOFT_ROOTS):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            certs = x509.load_pem_x509_certificates(path.read_bytes())
        self.roots = []
        for c in certs:
            fp = c.fingerprint(hashes.SHA256()).hex()
            if fp not in pinned:
                raise ValueError(f"{path}: root {fp} is not in the pinned list")
            self.roots.append(c)
        self._fps = {c.fingerprint(hashes.SHA256()) for c in self.roots}
        self._cache: dict[tuple[bytes, bytes], bool] = {}
        # leaf -> verified path. Signatures don't change, so a path found
        # once holds; validity dates are still checked on every call.
        self._paths: dict[x509.Certificate, list[x509.Certificate]] = {}

    def _issued_by(self, child: x509.Certificate, parent: x509.Certificate) -> bool:
        key = (child.fingerprint(hashes.SHA256()), parent.fingerprint(hashes.SHA256()))
        if key not in self._cache:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    child.verify_directly_issued_by(parent)
                self._cache[key] = True
            except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
                self._cache[key] = False
        return self._cache[key]

    def chain(self, leaf: x509.Certificate, pool: list[x509.Certificate],
              at: datetime | None = None) -> list[x509.Certificate] | None:
        """Path from leaf to a pinned root, or None. With `at`, every
        certificate must have been valid at that moment."""
        path = self._paths.get(leaf)
        if path is None:
            path = self._build(leaf, pool)
            if path is None:
                return None
            self._paths[leaf] = path
        if at is not None and not all(_valid_at(c, at) for c in path):
            return None
        return path

    def _build(self, leaf: x509.Certificate,
               pool: list[x509.Certificate]) -> list[x509.Certificate] | None:
        path = [leaf]
        cur = leaf
        for _ in range(8):
            if cur.fingerprint(hashes.SHA256()) in self._fps:
                return path
            nxt = None
            issuer = cur.issuer
            for cand in self.roots + list(pool):
                if cand is cur or cand.subject != issuer:
                    continue
                if self._issued_by(cur, cand):
                    nxt = cand
                    break
            if nxt is None:
                return None
            path.append(nxt)
            cur = nxt
        return None


def _valid_at(cert: x509.Certificate, at: datetime) -> bool:
    try:
        lo, hi = cert.not_valid_before_utc, cert.not_valid_after_utc
    except AttributeError:      # cryptography < 42
        lo = cert.not_valid_before.replace(tzinfo=timezone.utc)
        hi = cert.not_valid_after.replace(tzinfo=timezone.utc)
    return lo <= at <= hi


def _cn(cert: x509.Certificate) -> str:
    try:
        return cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except IndexError:
        return cert.subject.rfc4514_string()


def _org(cert: x509.Certificate) -> str:
    try:
        return cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)[0].value
    except IndexError:
        return ""


def is_microsoft_chain(path: list[x509.Certificate]) -> bool:
    if _org(path[0]) != "Microsoft Corporation":
        return False
    names = " ".join(_cn(c).lower() for c in path)
    return not any(m in names for m in _THIRD_PARTY_MARKERS)


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------

@dataclass
class SigResult:
    status: str          # unsigned | trusted | untrusted | fake | mismatch | invalid
    source: str = ""     # embedded | catalog:<name>
    signer: str = ""
    when: datetime | None = None
    detail: str = ""


def _check_signed_blob(blob: bytes, digests: dict[str, bytes], roots: RootStore,
                       source: str) -> SigResult:
    sd = parse_signed_data(blob)
    if sd.content_type != "spcIndirectData":
        return SigResult("invalid", source, detail="not an Authenticode signature")
    algo, signed_digest = indirect_digest(sd.content)
    if algo not in _HASHES:
        return SigResult("invalid", source, detail=f"unsupported digest {algo}")
    best: SigResult | None = None
    for si in sd.signers:
        cert = verify_signer(sd, si)
        if cert is None:
            best = best or SigResult("invalid", source, signer="?",
                                     detail="signature does not verify")
            continue
        signer = _cn(cert)
        actual = digests.get(algo)
        if actual is None:
            return SigResult("invalid", source, signer, detail=f"no {algo} digest")
        if actual != signed_digest:
            return SigResult("mismatch", source, signer,
                             detail="file changed after it was signed")
        when = signing_time(sd, si, roots)
        path = roots.chain(cert, sd.certs, when)
        if path is not None and is_microsoft_chain(path):
            return SigResult("trusted", source, signer, when)
        if path is not None:
            best = SigResult("untrusted", source, signer, when,
                             detail="third-party code signed through a Microsoft program (WHQL)")
        elif _org(cert) == "Microsoft Corporation" and roots.chain(cert, sd.certs) is None:
            best = SigResult("fake", source, signer, when,
                             detail="names Microsoft but does not chain to a Microsoft root")
        elif _org(cert) == "Microsoft Corporation":
            best = SigResult("untrusted", source, signer, when,
                             detail="a certificate was not valid at the signing time")
        else:
            best = SigResult("untrusted", source, signer, when,
                             detail="publisher is not on the trusted list")
    return best or SigResult("invalid", source, detail="no signers")


def verify_file(path: Path, catalogs: "CatalogIndex | None" = None,
                roots: RootStore | None = None) -> SigResult:
    roots = roots or default_roots()
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        head = fh.read(64 * 1024)
        layout = pe_layout(head, size)
        digests = _file_digests(fh, layout, size)
        blobs = []
        if layout.cert_size:
            fh.seek(layout.cert_off)
            table = fh.read(layout.cert_size)
            shifted = PELayout(layout.checksum_off, layout.secdir_off, 0, len(table))
            blobs = embedded_signatures(table, shifted)
    result = SigResult("unsigned")
    if blobs:
        # Only the primary signature. Nested (dual) signatures aren't followed.
        try:
            result = _check_signed_blob(blobs[0], digests, roots, "embedded")
        except Exception as e:  # noqa: BLE001 - a hostile file must not stop the scan
            result = SigResult("invalid", "embedded",
                               detail=f"malformed signature ({type(e).__name__})")
    if result.status == "trusted":
        return result
    if catalogs is not None:
        # A catalog vouches for these exact bytes, so it wins over a broken
        # or foreign embedded signature.
        hit = catalogs.lookup(digests)
        if hit is not None:
            return hit
    return result


# --------------------------------------------------------------------------
# Catalogs
# --------------------------------------------------------------------------

class CatalogIndex:
    """Digest -> catalog for every Microsoft-signed .cat in a CatRoot folder.
    Catalogs that don't verify, or that aren't signed by Microsoft, are
    ignored, so planting a .cat file gets an attacker nothing."""

    def __init__(self, folder: Path, roots: RootStore | None = None):
        self.roots = roots or default_roots()
        self.folder = folder
        self.index: dict[bytes, SigResult] = {}
        self.loaded = self.rejected = 0
        for cat in sorted(folder.glob("*.cat")) if folder.is_dir() else []:
            try:
                self._load(cat)
            except Exception:   # noqa: BLE001 - one bad catalog must not stop the index
                self.rejected += 1

    def _load(self, cat: Path) -> None:
        sd = parse_signed_data(cat.read_bytes())
        if sd.content_type != "ctl":
            raise FormatError("not a catalog")
        for si in sd.signers:
            cert = verify_signer(sd, si)
            if cert is None:
                continue
            when = signing_time(sd, si, self.roots)
            path = self.roots.chain(cert, sd.certs, when)
            if path is None or not is_microsoft_chain(path):
                continue
            res = SigResult("trusted", f"catalog:{cat.name}", _cn(cert), when)
            for d in _catalog_digests(sd.content):
                self.index.setdefault(d, res)
            self.loaded += 1
            return
        self.rejected += 1

    def lookup(self, digests: dict[str, bytes]) -> SigResult | None:
        for d in digests.values():
            if d in self.index:
                return self.index[d]
        return None


_SPC_INDIRECT = bytes.fromhex("2b060104018237020104")   # 1.3.6.1.4.1.311.2.1.4


def _catalog_digests(ctl: Node):
    """Digests from the trustedSubjects of a CertificateTrustList."""
    seqs = [n for n in ctl.children() if n.tag == 0x30]
    # subjectUsage, subjectAlgorithm, trustedSubjects are the SEQUENCEs; the
    # subjects list is the one whose items start with an OCTET STRING.
    for seq in seqs:
        items = seq.children()
        if not items or items[0].tag != 0x30:
            continue
        first = items[0].children()
        if not first or first[0].tag != 0x04:
            continue
        for subj in items:
            parts = subj.children()
            if len(parts) < 2:
                continue
            for attr in parts[1].children():
                a = attr.children()
                if a[0].content != _SPC_INDIRECT:
                    continue
                for val in a[1].children():
                    try:
                        _algo_name, digest = indirect_digest(val)
                        yield digest
                    except (FormatError, IndexError):
                        pass
        return


_DEFAULT_ROOTS: RootStore | None = None


def default_roots() -> RootStore:
    global _DEFAULT_ROOTS
    if _DEFAULT_ROOTS is None:
        _DEFAULT_ROOTS = RootStore()
    return _DEFAULT_ROOTS
