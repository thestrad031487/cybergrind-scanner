# Building the real NSRL known-good bloom (SHA-256)

A data/nsrl.bloom keyed on SHA-256, from NIST's modern-minimal RDS.
The extracted RDSv3 SQLite DB is ~170 GB, so use a disk with ~220 GB free on a
*direct* connection (SATA/NVMe). A cheap USB-NVMe enclosure disconnected under
sustained write during testing (2026-10-22) — avoid USB bridges for this.

## Source (confirmed working 2026-10)
The /RDS/current/ paths 403; the bucket denies listing. Use the dated full-SQL path.
The current FULL baseline is 2026.03.1 (later releases are deltas only):
  https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_2026.03.1/RDS_2026.03.1_modern_minimal.zip
(18.8 GB zipped -> ~170 GB extracted). Check the NSRL download page for a newer FULL release.

## Steps
    # on the build disk, e.g. /mnt/nsrl (ext4, ~220 GB free)
    cd /mnt/nsrl
    curl -L -C - -O ".../RDS_2026.03.1_modern_minimal.zip"
    unzip RDS_2026.03.1_modern_minimal.zip      # yields RDS_*/RDS_*.db
    rm -f RDS_2026.03.1_modern_minimal.zip      # DELETE the zip immediately (disk is tight)
    cd ~/cybergrind-scanner && source .venv/bin/activate
    python scripts/build_nsrl_bloom.py /mnt/nsrl/RDS_*/*.db data/nsrl.bloom
    export CGSCAN_NSRL_BLOOM="$PWD/data/nsrl.bloom"

## Notes
- Delete the zip BEFORE/along with extraction — on a 222 GB disk, zip + DB together overflow.
- data/*.bloom is gitignored (generated). Keep it with the tool, not in git.
- NSRL lists some hacking tools as "known software": a hit means "known," not "safe".
  The verdict rule already caps this — allowlist never hides MALWARE, only downgrades Suspicious.
