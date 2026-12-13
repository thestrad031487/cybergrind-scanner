from __future__ import annotations
from pathlib import Path

from cgscan import authenticode as A
from cgscan.checks import Check
from cgscan.core import Property, Verdict

CATROOT = ("Windows", "System32", "CatRoot", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}")


def _resolve_ci(root: Path, parts) -> Path | None:
    """Follow `parts` under `root` ignoring case, the way Windows would."""
    cur = root
    for part in parts:
        nxt = cur / part
        if not nxt.is_dir():
            try:
                nxt = next(p for p in cur.iterdir()
                           if p.name.lower() == part.lower() and p.is_dir())
            except (StopIteration, OSError):
                return None
        cur = nxt
    return cur


class SignatureCheck(Check):
    """Offline Authenticode check for PE files.

    A file signed by Microsoft (embedded, or listed in a Microsoft-signed
    catalog on the scanned volume) gets an `allowlist:` property, so it's
    treated like an NSRL hit: weak findings are quieted and the network
    lookup is skipped, but a malware verdict still stands.

    Two results argue the other way: a signature that verifies but no longer
    matches the file, and a certificate that names Microsoft without chaining
    to a Microsoft root. Both are flagged Suspicious."""
    name = "signature"
    # A file already on a hash allowlist can't have a mismatched signature
    # worth reporting, and skipping it saves a full read on 100k+ NSRL hits.
    skip_if_allowlisted = True

    def __init__(self, win_root: Path | None = None,
                 roots: A.RootStore | None = None):
        self.win_root = win_root
        self._catalogs: A.CatalogIndex | None = None
        self._catalogs_tried = False
        self.roots = roots
        if self.roots is None:
            try:
                self.roots = A.default_roots()
            except (OSError, ValueError):
                self.roots = None

    def prepare(self) -> None:
        """Load the catalog index now, so forked scan workers share it."""
        _ = self.catalogs

    @property
    def catalogs(self) -> A.CatalogIndex | None:
        if not self._catalogs_tried:
            self._catalogs_tried = True
            if self.win_root is not None:
                folder = _resolve_ci(self.win_root, CATROOT)
                if folder is not None:
                    self._catalogs = A.CatalogIndex(folder, self.roots)
        return self._catalogs

    def _verify(self, path: Path) -> A.SigResult | None:
        """SigResult for a PE file, None for anything else. Raises on
        unexpected parser errors; callers decide how to report those."""
        if self.roots is None:
            return None
        try:
            with open(path, "rb") as fh:
                if fh.read(2) != b"MZ":
                    return None
            r = A.verify_file(path, None, self.roots)
            if r.status != "trusted" and self.win_root is not None:
                r = A.verify_file(path, self.catalogs, self.roots)
        except (A.FormatError, OSError):
            return None
        return r

    def describe(self, path: Path) -> dict | None:
        """Short signature summary for reports: status is one of microsoft,
        other, unsigned, mismatch, fake, unverified. None if not a PE file."""
        try:
            r = self._verify(path)
        except Exception:   # noqa: BLE001 - hostile files; report, don't crash
            return {"status": "unverified", "signer": "", "how": "could not parse the signature"}
        if r is None:
            return None
        status = {"trusted": "microsoft", "untrusted": "other", "invalid": "unverified"
                  }.get(r.status, r.status)
        how = r.source.replace("catalog:", "catalog ")
        if r.when:
            how = f"{how}, {r.when:%Y-%m-%d}" if how else f"{r.when:%Y-%m-%d}"
        if status in ("other", "unverified", "fake") and r.detail:
            how = f"{how}; {r.detail}" if how else r.detail
        return {"status": status, "signer": r.signer, "how": how}

    def run(self, path: Path) -> list[Property]:
        try:
            r = self._verify(path)
        except Exception:   # noqa: BLE001 - parsing hostile files; never kill the scan
            return [Property("signature:unverified", Verdict.CLEAN,
                             "could not parse the signature")]
        if r is None:
            return []
        when = f", signed {r.when:%Y-%m-%d}" if r.when else ""
        where = r.source.replace("catalog:", "catalog ")
        if r.status == "trusted":
            return [Property("allowlist:authenticode", Verdict.CLEAN,
                             f"signed by {r.signer} ({where}{when})")]
        if r.status == "mismatch":
            return [Property("signature:mismatch", Verdict.SUSPICIOUS,
                             f"signature by {r.signer} no longer matches the file")]
        if r.status == "fake":
            return [Property("signature:fake-microsoft", Verdict.SUSPICIOUS,
                             f"signed as {r.signer!r}, {r.detail}")]
        if r.status == "untrusted":
            return [Property("signature:other", Verdict.CLEAN,
                             f"signed by {r.signer}: {r.detail}")]
        if r.status == "invalid":
            return [Property("signature:unverified", Verdict.CLEAN, r.detail)]
        return []
