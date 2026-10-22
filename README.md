# cybergrind-scanner

A property-based malware scanner. Each check contributes *properties* to a file;
properties collapse to a verdict by priority (Malware > Suspicious > PUP > Clean).

Design notes: the property/verdict model is modeled on a commercial on-demand
scanner's architecture, rebuilt from scratch with open-source components
(YARA, and hash-reputation lookups). No third-party code or signatures are reused.

## Usage
    python -m cgscan.cli /path/to/scan --rules rules/

## Checks
- `yara`: matches YARA rules in `rules/`; rule `meta: weight = malware|suspicious|pup`

## Allowlist (NSRL known-good)
`AllowlistCheck` loads a Bloom filter of known-good SHA-256 hashes (`data/nsrl.bloom`,
gitignored). A hit emits a CLEAN property that downgrades Suspicious/PUP findings but
never hides a confirmed Malware hash. Build it with `scripts/build_nsrl_bloom.py` from
NIST's modern-minimal RDS (very large; run on a host with disk + bandwidth, not the
analysis sandbox). Absent the file, the check is skipped cleanly.

### Building a known-good bloom
Full NSRL is large (see `docs/nsrl_build.md`). For a quick local allowlist, build
from your own trusted binaries:

    find /usr/bin /usr/sbin /bin -type f | xargs sha256sum > sys.txt
    python scripts/build_bloom_from_hashes.py sys.txt data/known_good.bloom
    export CGSCAN_NSRL_BLOOM="$PWD/data/known_good.bloom"

Point the scanner at any bloom via `CGSCAN_NSRL_BLOOM`, or drop it at `data/nsrl.bloom`.
