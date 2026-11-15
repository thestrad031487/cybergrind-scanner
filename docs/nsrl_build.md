# Building the NSRL known-good bloom (SHA-256)

This builds `nsrl.bloom`, a Bloom filter of every SHA-256 in NIST's
modern-minimal RDS. The allowlist check uses it to mark known software as
known-good. A hit can downgrade Suspicious or PUP findings to Clean. It never
hides Malware.

NSRL lists some hacking tools as "known software", so a hit means "known",
not "safe". The verdict rule already accounts for that.

## What to expect (RDS 2026.03.1)

| | |
|---|---|
| Download | 18.8 GB zip |
| Extracted DB | ~170 GB SQLite |
| Peak disk use | ~190 GB (zip + DB together, before the zip is deleted) |
| Hashes | 432,866,777 |
| Output | `nsrl.bloom`, 1,555.9 MB, false-positive rate 1e-6 |
| Build time | ~1 h 15 min CPU on 4 cores, plus ~45 min download and ~45 min test/extract |
| Peak RAM | 5.8 GB (give the build at least 6 GB) |
| SHA-256 of the result | `5690e2bfdd782e5f59dd8728d2e06ad07f9f5b0798982c3bb11a88618c8de833` |

The build is deterministic: the same RDS release and the same `bloom.py`
produce the same file, so that hash is a useful check after copying it around.

## Source

The bucket denies listing and the `/RDS/current/` paths return 403, so use
the dated path. 2026.03.1 is the current full baseline (later releases so far
are deltas only):

    https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_2026.03.1/RDS_2026.03.1_modern_minimal.zip

To check for a newer full release without listing the bucket:

    for v in 2026.09.1 2026.06.1 2026.03.1; do
      printf "%s: " $v
      wget -q --spider "https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_$v/RDS_${v}_modern_minimal.zip" \
        && echo exists || echo no
    done

## Where to build it

Use a disk on a direct SATA/NVMe connection. A cheap USB-NVMe enclosure
dropped off the bus under the sustained ~170 GB write during testing
(2026-10-22). The drive was fine; the USB bridge wasn't.

**Recommended: a throwaway container on a Proxmox host.** This is what
produced the 2026.03.1 bloom (2026-11-14). It keeps the 190 GB of scratch
data off your workstation and goes away when you're done.

Put the container disk on storage with plenty of headroom. Don't push a ZFS
pool past ~80% for this; ZFS slows down badly when nearly full and every
other guest on that pool feels it. An LVM-thin pool on NVMe worked well.

### 1. Create the container (on the Proxmox host)

    pct create <ID> <storage>:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst \
      --hostname nsrl-build --cores 4 --memory 6144 --swap 1024 \
      --rootfs <thin-storage>:240 \
      --net0 name=eth0,bridge=vmbr0,ip=dhcp,firewall=0 \
      --unprivileged 1 --features nesting=1 --onboot 0 --start 1

    pct exec <ID> -- bash -c 'apt-get update -qq && \
      DEBIAN_FRONTEND=noninteractive apt-get -y install python3 unzip sqlite3 wget ca-certificates'

The Debian CT template has no `curl`; `wget` is enough. The build only needs
`cgscan/bloom.py` and the standard library, so there's no venv or pip step.

### 2. Copy the code in (never the secrets)

From the workstation, send only the code, not `.env`, `.venv`, `.git` or `data/`:

    tar -czf - cgscan scripts | ssh root@<proxmox-host> 'cat > /tmp/cgscan-src.tgz'

On the Proxmox host:

    pct push <ID> /tmp/cgscan-src.tgz /root/cgscan-src.tgz && rm /tmp/cgscan-src.tgz
    pct exec <ID> -- bash -c 'mkdir -p /root/cybergrind-scanner && \
      tar -xzf /root/cgscan-src.tgz -C /root/cybergrind-scanner'

### 3. Download, then build, as systemd units

Running both as transient systemd units means they keep going after you
close the SSH session. Start the download:

    pct exec <ID> -- bash -c "mkdir -p /root/nsrl && systemd-run --unit=nsrl-dl \
      --working-directory=/root/nsrl wget -c -q -O RDS_modern_minimal.zip \
      https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/rds_2026.03.1/RDS_2026.03.1_modern_minimal.zip"

Then queue the build. It waits for the download, tests the zip, extracts,
deletes the zip, builds the bloom and writes a checksum. `set -e` stops it at
the first failure, so a broken download never turns into a bad bloom.

    cat > /tmp/run_build.sh <<'EOF'
    #!/bin/bash
    set -euo pipefail
    cd /root/nsrl
    while systemctl is-active --quiet nsrl-dl; do sleep 30; done
    unzip -tq RDS_modern_minimal.zip
    unzip -o -q RDS_modern_minimal.zip
    rm -f RDS_modern_minimal.zip
    DB=$(ls -1 /root/nsrl/RDS_*/*.db | head -1)
    cd /root/cybergrind-scanner && mkdir -p data
    python3 -u scripts/build_nsrl_bloom.py "$DB" data/nsrl.bloom
    sha256sum data/nsrl.bloom | tee data/nsrl.bloom.sha256
    echo DONE
    EOF
    pct push <ID> /tmp/run_build.sh /root/nsrl/run_build.sh --perms 755 && rm /tmp/run_build.sh
    pct exec <ID> -- systemd-run --unit=nsrl-build /root/nsrl/run_build.sh

Watch it with:

    pct exec <ID> -- journalctl -u nsrl-build -n 15 --no-pager

Confirm the download exited cleanly with
`pct exec <ID> -- systemctl show nsrl-dl -p Result -p ExecMainStatus`
(`Result=success`, `ExecMainStatus=0`).

### 4. Copy it out, keep a backup, delete the container

    pct pull <ID> /root/cybergrind-scanner/data/nsrl.bloom /root/nsrl.bloom
    pct pull <ID> /root/cybergrind-scanner/data/nsrl.bloom.sha256 /root/nsrl.bloom.sha256

Copy it to each scanner host (see "Installing it" below) and check the
SHA-256 on every copy. Keep one copy on backup storage so you never have to
rebuild for the same release. Then:

    pct stop <ID> && pct destroy <ID> --purge

**Alternative: build on a workstation.** Same steps on a direct-attached ext4
disk with ~200 GB free: download, `unzip -t`, extract, delete the zip, run
`python scripts/build_nsrl_bloom.py <path to RDS_*.db> data/nsrl.bloom`. If
the disk can't hold zip and DB together, delete the zip as soon as
extraction succeeds.

## Installing it

The allowlist check loads blooms in this order of precedence:

1. `CGSCAN_ALLOW_BLOOMS`: several paths separated by `:`
2. `CGSCAN_NSRL_BLOOM`: one path (older setting, still supported)
3. otherwise, every `*.bloom` in the repo's `data/` folder

Blooms are memory-mapped read-only, so even the 1.5 GB NSRL file costs a
scan only a few tens of MB (measured: 28-32 MB peak, 0.09 s to load).
Loading several blooms is cheap. Use NSRL together with a local allowlist
built from the host's own binaries, because NSRL covers few distro-built
Linux packages (an Arch or Ubuntu `/usr/bin/ls` usually isn't in it).

**Workstation / dev checkout:** drop `nsrl.bloom` into `data/` next to any
local bloom (e.g. `known_good.bloom`). Nothing else to configure.
`data/*.bloom` is gitignored.

**Server install** (`/opt/cgscan`, runs as the `cgscan` user, local bloom
rebuilt weekly by `cgscan-bloom-rebuild` into `/var/lib/cgscan/server.bloom`):

    sudo install -o root -g cgscan -m 640 nsrl.bloom /var/lib/cgscan/nsrl.bloom
    sudo sha256sum /var/lib/cgscan/nsrl.bloom

and in `/opt/cgscan/.env` replace the `CGSCAN_NSRL_BLOOM=` line with:

    CGSCAN_ALLOW_BLOOMS=/var/lib/cgscan/server.bloom:/var/lib/cgscan/nsrl.bloom

`cgscan-bloom-rebuild` only ever writes `server.bloom`, so it won't touch
the NSRL file.

**Check it as the scanner user:**

    sudo bash -c 'cd /opt/cgscan && runuser -u cgscan -- env \
      CGSCAN_ALLOW_BLOOMS=/var/lib/cgscan/server.bloom:/var/lib/cgscan/nsrl.bloom \
      .venv/bin/python -c "
    import resource; from pathlib import Path
    from cgscan.checks.allowlist_check import AllowlistCheck as A
    a = A(); print([n for n, _ in a.blooms], [p.name for p in a.run(Path(\"/usr/bin/ls\"))],
                   resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, \"MB\")"'

Expect `['server', 'nsrl'] ['allowlist:server'] <~30> MB`.

The CLI's `--json` report lists only flagged or errored files, so a clean
file shows up in `summary.clean`, not in `results`.

## Notes

- Hits are named after the bloom file: `allowlist:nsrl`, `allowlist:server`,
  `allowlist:known_good`.
- `BloomFilter.load()` maps the file read-only; `add()` on it raises. Use
  `BloomFilter.load(path, use_mmap=False)` if you need a writable copy.
- FileTrove's prebuilt NSRL bloom is SHA-1 keyed, so it doesn't work with
  this scanner's SHA-256 model.
