# Wazuh integration

Realtime scanning on a Wazuh agent. When FIM sees a file added or changed in a
watched folder, the manager fires an active response on that agent, the agent
scans the one file as an unprivileged `cgscan` user, and the result comes back
to the manager as an alert.

```
file lands in /tmp
  -> agent FIM (realtime)
  -> manager rule 100600
  -> active response cgscan-ar on the same agent
  -> cgscan runs as user cgscan, writes one JSON line to /var/log/cgscan/cgscan.json
  -> agent logcollector ships the line
  -> manager rules 100610-100615 alert on exit_code
```

First deployed on an Ubuntu Server agent with the manager in
wazuh-docker on a separate host, Wazuh 4.14.3 on both. Replace `YOUR_USER` in the
agent snippet, rules, `cgscan-ar` and `cgscan-sweep.service` with your own paths.

## Files

| File | Where it goes |
|---|---|
| `cgscan-ar` | agent: `/var/ossec/active-response/bin/cgscan-ar`, `root:wazuh`, mode 750 |
| `agent/cgscan_agent_ossec.xml` | agent: appended to `/var/ossec/etc/ossec.conf` |
| `manager/cgscan_manager_ossec.xml` | manager: appended to `ossec.conf` |
| `manager/cgscan_rules.xml` | manager: `/var/ossec/etc/rules/cgscan_rules.xml`, `wazuh:wazuh`, mode 660 |
| `cgscan-sweep` | agent: `/usr/local/sbin/cgscan-sweep`, `root:root`, mode 755 |
| `agent/systemd/cgscan-sweep.{service,timer}` | agent: `/etc/systemd/system/` |
| `cgscan-bloom-rebuild` | agent: `/usr/local/sbin/cgscan-bloom-rebuild`, `root:root`, mode 755 |
| `agent/systemd/cgscan-bloom-rebuild.{service,timer}` | agent: `/etc/systemd/system/` |
| `cgscan-yara-update` | agent: `/usr/local/sbin/cgscan-yara-update`, `root:root`, mode 755 |
| `agent/systemd/cgscan-yara-update.{service,timer}` | agent: `/etc/systemd/system/` |

## Agent setup

1. Clone the repo to `/opt/cgscan`, build `.venv`, install `requirements.txt`.
2. Create the service user: `useradd --system --no-create-home --shell /usr/sbin/nologin cgscan`.
3. Write `/opt/cgscan/.env` with `read -s` so the key never echoes. Owner `root:cgscan`, mode 640.
4. Create `/var/log/cgscan` (mode 750) and a logrotate entry for `cgscan.json`.
5. Install `cgscan-ar` as above, then test it by piping a fake AR message into it:
   `echo '{"version":1,"command":"add","parameters":{"alert":{"syscheck":{"path":"/usr/bin/ls"}}}}' | sudo /var/ossec/active-response/bin/cgscan-ar`
6. Append the agent snippet, restart `wazuh-agent`, and check `ossec.log` for
   "Monitoring path" lines and "Analyzing file: '/var/log/cgscan/cgscan.json'".
7. If any watched or swept folder is under a `750` home directory, give `cgscan`
   traverse-only access: `setfacl -m u:cgscan:x /home/<user>`. Check first that
   nothing secret in that home is world-readable, because `cgscan` can now reach it by path.

## Manager setup (wazuh-docker)

- `docker cp` the rules file into the manager container and fix owner/mode.
- Append the manager snippet to `config/wazuh_cluster/wazuh_manager.conf` on the host.
- **`docker compose restart` does not copy that file into the live config.** Apply it with:
  `docker exec <mgr> cp /wazuh-config-mount/etc/ossec.conf /var/ossec/etc/ossec.conf && docker exec <mgr> /var/ossec/bin/wazuh-control restart`
- Check the rules with `wazuh-logtest` by piping in a sample `cgscan.json` line.

## Rules

| ID | Level | Fires on |
|---|---|---|
| 100600 | 3 | FIM add/modify in a watched folder (triggers the scan) |
| 100611 | 2 | clean (exit 0) |
| 100612 | 7 | PUP (exit 10) |
| 100613 | 10 | suspicious (exit 20) |
| 100614 | 12 | malware (exit 30) |
| 100615 | 5 | scan failed or unverified (exit 2) |
| 100620 | 3 | nightly sweep summary |
| 100621 | 5 | sweep hit its file cap, some changed files skipped |

## Nightly sweep

Busy folders (CI runner `_work` dirs) are too noisy for realtime FIM, so a
systemd timer runs `cgscan-sweep` at about 03:17. It finds regular files changed
in the last 25 hours (skipping `.git`, symlinks and files over 4 GB), newest
first, capped at 2000 per run, and passes the list to one scanner process via
`cgscan --files-from -`. Flagged or failed files get one log line each, so rules
100610-100615 alert on them like realtime results. Every run also writes one
summary line, which rules 100620/100621 pick up. It counts files over 4 GB as
`too_large`, and files over 200 MB that YARA only searched in part as `partial`.
If the scanner fails outright, the sweep logs one exit-2 line instead of one per
file.

Run it by hand with `sudo systemctl start cgscan-sweep.service`, then check
`journalctl -u cgscan-sweep` and the end of `cgscan.json`.

## Notes

- Only watch quiet folders. Every change becomes an alert and a scan.
- Docker's runc drops `/tmp/runc-process*` files constantly; the agent snippet
  ignores them. Add other churny patterns the same way.
- Most `/tmp` files are mode 600 and owned by other users, so the wrapper
  snapshots each file as root into `/var/lib/cgscan/snap/` (`root:cgscan` 750),
  scans the copy as `cgscan`, and deletes it. The file is opened with
  `O_NOFOLLOW`, must be a regular file, and its real path (from
  `/proc/self/fd`) must be inside a watched folder, so a swapped-in symlink
  can't get root to copy something like `/etc/shadow`. Keep `ALLOWED_ROOTS` in
  the wrapper in line with the FIM folders.
- Files that vanish first, symlinks, FIFOs and devices are skipped quietly;
  files over 200 MB or outside the watched folders are logged as skipped (exit 2).
  The limit stays here, unlike in the sweep, because each file is copied first
  and scans run one at a time with a 120 s timeout.
- MalwareBazaar budget: 1500 lookups per UTC day from realtime scans. Past
  that, hash lookups pause until midnight UTC (other checks still run), results
  carry a `note`, and one exit-2 line fires rule 100615 once. Counter lives in
  `/var/lib/cgscan/mb-budget.json`.
- Scans run one at a time (flock), with a 120 s timeout.
- `/tmp/containerd-mount*` is ignored: containerd mounts whole image
  filesystems there during builds (~8,000 files per build, Nov 2026). Image
  contents are better scanned as images (syft/grype in CI), not file by file.

## Allowlist rebuild

The allowlist tier trusts a Bloom filter of this host's own system binaries. A
weekly timer (Sundays about 04:30 America/Chicago) runs `cgscan-bloom-rebuild`:

1. `debsums -s` first. If any package file under `/usr/{bin,sbin,lib,libexec}`
   has changed, it does **not** rebuild and logs an exit-2 line instead, which
   rule 100615 alerts on. A tampered binary never gets allowlisted.
2. Hashes those folders as root, builds the bloom as `cgscan` in
   `/var/lib/cgscan/build/` (`cgscan:cgscan` 700), then moves it to
   `/var/lib/cgscan/server.bloom` as `root:cgscan` 640. The scanner can read it
   but can't change it.
3. Refuses to swap in a bloom with fewer than 1000 hashes.

The scanner finds it through `CGSCAN_NSRL_BLOOM=/var/lib/cgscan/server.bloom`
in `/opt/cgscan/.env`. Run it by hand with
`sudo systemctl start cgscan-bloom-rebuild.service`.

## YARA rules

The scanner loads one precompiled file, `/var/lib/cgscan/rules.yarc`
(`root:cgscan` 640), set by `CGSCAN_YARA_COMPILED` in `/opt/cgscan/.env`.
Loading ~5,000 rules this way takes well under a second per scan. If the file
is missing, every scan fails with exit 2, so a broken setup is loud, not silent.

It holds the repo's own `rules/*.yar` plus YARA Forge's core package. Public
rules carry a 0-100 `score` instead of a `weight`: 80+ maps to Malware, 60-79
to Suspicious, 40-59 to PUP, under 40 is ignored. An explicit `weight` meta wins.

Vendor rules are under mixed licenses (DRL 1.1, Elastic License, others): fine
for personal use, never committed (`rules/vendor/` is gitignored).

A weekly timer (Sundays about 05:00 America/Chicago) runs `cgscan-yara-update`:

1. Downloads the latest core package (HTTPS, 50 MB cap) and takes out only
   `yara-rules-core.yar`, by name.
2. Compiles it with the repo rules as `cgscan`.
3. Gates with the new rules: at least 1,000 rules, an EICAR canary must come
   back Malware, and the host's own `/usr/bin`, `/usr/sbin`, `/usr/lib` files
   must produce zero hits.
4. Only then installs the new `rules.yarc` as a root-written copy.

Any failure keeps the current rules and logs an exit-2 line (rule 100615).
Success logs a `kind: yara_update` line. Run by hand with
`sudo systemctl start cgscan-yara-update.service`.

Lesson from setup: copy rule files with a hash check before installing.
An `scp` still in progress once left a truncated copy that failed to compile.
