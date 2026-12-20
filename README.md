# cybergrind-scanner

A malware scanner and offline Windows cleaner that runs on Linux. Point it at a folder, or at the disk of a Windows machine mounted from a Linux boot, and it tells you what looks bad, what starts it automatically, and can remove both with a backup of everything it touches.

I started it after taking apart Sophos Scan & Clean (HitmanPro underneath) to see how a "second opinion" scanner decides what's malware. The design copies its core idea: every check adds evidence about a file, and a fixed priority turns that evidence into one verdict. Everything else here is my own.

This is a personal project. I use it on my own machines, family machines and test VMs. It works on real Windows 11 disks, but read the safety notes before you point it at something you care about.

## What it does

- Scans files with five checks: SHA-256 allowlists (NSRL and your own, as Bloom filters), an offline Authenticode signature check, YARA rules, a MalwareBazaar hash lookup, and TLSH fuzzy matching against known-bad samples.
- Scans an offline Windows volume (`--windows`): refuses read-write mounts, skips pagefile/hiberfil and System Volume Information, never follows junctions, reports `C:\` paths.
- Quarantines flagged files into an AES-256 encrypted zip before anything is deleted, and can restore them.
- Reads what starts automatically from the offline registry hives, scheduled tasks and Startup folders (`--autoruns`), and links each entry to the verdict of the file it launches and who signed it. An unsigned program started from a user folder is listed even when no check flags it.
- Removes that persistence offline (`remediate`): Run keys, scheduled tasks, services, Winlogon changes and Defender exclusions that cover flagged files. Every hive is backed up first and `remediate undo` puts it back byte for byte.
- Writes one HTML report per cleanup, with a plain-language summary at the top for whoever owns the machine.

## Safety notes

- The tool never edits a registry hive where it lies. It copies the hive out, replays its transaction logs if Windows didn't close it cleanly, edits the copy with hivex, re-reads the result with a second parser (regipy), backs up the original, and only then writes it back in place.
- It refuses to write to an NTFS volume that Windows marked dirty. ntfs3 refuses those read-write mounts on its own; ntfs-3g mounts them anyway, which is why the tool checks the dirty flag and the journal itself. Use ntfs3 for read-write mounts: ntfs-3g resets an open journal as it mounts, and after that nothing can tell it was open.
- It refuses hibernated volumes (Fast Startup). Windows would resume from memory and undo the changes.
- It only acts on autoruns whose target file was rated Malware (Suspicious is opt-in). It never touches registry hives, shell history, the Windows Search index or System32 when quarantining, because a match inside those is almost always a string, not a dropped binary.
- An allowlist hit can lower a weak verdict to Clean but can never hide Malware. NSRL includes offensive tools and even the EICAR test file.
- A Microsoft signature counts the same way. Signatures and the catalogs in `System32\CatRoot` are verified offline against pinned Microsoft roots, but revocation can't be checked without a network, so a signature can quiet a weak finding and never a Malware verdict. Third-party drivers signed through Microsoft's WHQL program don't count as Microsoft.
- Take a disk image first if the data matters. Backups and undo cover what this tool changes, not a failing disk.

## Install

Linux, Python 3.12 or newer (tested on 3.12, 3.13 and 3.14).

```sh
git clone https://github.com/thestrad031487/cybergrind-scanner
cd cybergrind-scanner
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

`python-magic` needs libmagic (`libmagic1` on Debian/Ubuntu, `file` on Arch).

Offline remediation also needs hivex's Python bindings, which only come from distro packages and are built for that distro's Python. On Debian or Ubuntu:

```sh
sudo apt install python3-hivex
python3 -m venv --system-site-packages .venv
```

Everything else works without hivex, and `remediate --dry-run` doesn't need it.

## Configuration

Settings come from environment variables or a `.env` file in the repo folder (gitignored). Nothing secret belongs anywhere else.

| Variable | What it does |
|---|---|
| `CGSCAN_MB_KEY` | Your own MalwareBazaar API key ([abuse.ch](https://bazaar.abuse.ch/)). Without it the hash lookup is skipped. Only SHA-256 hashes are sent, never files. |
| `CGSCAN_ALLOW_BLOOMS` | `:`-separated list of allowlist `.bloom` files. Default: every `data/*.bloom`. |
| `CGSCAN_YARA_COMPILED` | A compiled rule set (`.yarc`) to use instead of `rules/*.yar`. |
| `CGSCAN_QUARANTINE_PASS` | Archive password. If unset you're prompted on the terminal, which is the better option on a shared machine. |

Data that isn't in this repo, on purpose:

- The NSRL allowlist. Build it yourself from NIST's RDS with `docs/nsrl_build.md` (about 1.5 GB, a 6 GB RAM container and an hour of CPU).
- Third-party YARA rules. `rules/demo.yar` ships an EICAR rule for testing. For real use, download [YARA Forge](https://github.com/YARAHQ/yara-forge) into `rules/vendor/` and compile it with `scripts/build_yara.py`. Those rules keep their own licenses, which is why they aren't redistributed here.

## Scanning

```sh
.venv/bin/python -m cgscan.cli /path/to/file-or-folder
.venv/bin/python -m cgscan.cli /path --json
find /srv -newer /tmp/marker -type f | .venv/bin/python -m cgscan.cli --files-from -
```

Exit codes: 0 clean, 10 PUP, 20 suspicious, 30 malware, 2 error. A scan where every file looked clean but a check failed returns 2, because "clean" wasn't actually verified.

## Cleaning an offline Windows disk

Boot the machine from a Linux USB (`live/` builds one with the scanner on it, see `live/README.md`), or attach its disk to a Linux box or VM. Use a case folder per machine; it ends up holding the scan records, the encrypted backups and the report.

1. Find the Windows partition.

   ```sh
   sudo .venv/bin/python -m cgscan.cli volumes
   ```

   It lists NTFS and BitLocker partitions, says which one holds Windows, and whether Windows was shut down cleanly (can be cleaned) or left hibernated or dirty (scan only for now). It mounts and changes nothing.

2. Mount Windows read-only and look first.

   ```sh
   sudo .venv/bin/python -m cgscan.cli volumes mount
   .venv/bin/python -m cgscan.cli /mnt/win --windows --autoruns --case ~/cases/laptop1
   ```

   `--autoruns-only` instead of `--autoruns` scans just the files that start automatically: seconds instead of the 20+ minutes a full Windows 11 disk takes.

   `volumes mount` picks the Windows partition if there's only one; otherwise name it (`volumes mount /dev/sdX3`). It uses `/mnt/win` unless you pass `--at DIR`.

3. Remount read-write. The tool refuses if Windows wasn't shut down cleanly. In that case boot Windows, let it check the disk (`chkdsk C: /f`, or one restart), run `shutdown /s /t 0` and try again. Don't force it.

   ```sh
   sudo .venv/bin/python -m cgscan.cli volumes unmount
   sudo .venv/bin/python -m cgscan.cli volumes mount --rw
   ```

4. Quarantine, remove the persistence, then delete the files, in that order. Remediation needs the files still in place to link them to their startup entries.

   ```sh
   .venv/bin/python -m cgscan.cli /mnt/win --windows --allow-rw --autoruns-only --quarantine --case ~/cases/laptop1
   .venv/bin/python -m cgscan.cli remediate /mnt/win --dry-run
   .venv/bin/python -m cgscan.cli remediate /mnt/win --case ~/cases/laptop1
   .venv/bin/python -m cgscan.cli quarantine remove ~/cases/laptop1/quarantine/cgq-*.zip
   ```

   Each destructive step shows its plan and asks you to type a confirmation word.

5. Build the report, unmount and boot Windows.

   ```sh
   .venv/bin/python -m cgscan.cli report ~/cases/laptop1
   sudo .venv/bin/python -m cgscan.cli volumes unmount
   ```

If Windows doesn't come up right, mount the disk again and run `remediate undo ~/cases/laptop1/remediation/cgr-*.zip`. It refuses if Windows has changed the hives since, unless you pass `--force`.

A dry run with `--case` also saves the plan under `CASE/plans/` and prints its fingerprint. Pass that to `remediate --expect-plan SHA256` and the real run refuses to touch anything unless the plan it works out on the disk matches the one you reviewed.

## Local web UI

```sh
.venv/bin/python -m cgscan.cli serve --case-root ~/cases
```

It prints a one-time link to a page on 127.0.0.1 (nothing else can reach it; use `ssh -L 8742:127.0.0.1:8742 host` from another machine). From there you can start a case, scan, check and apply the remediation plan, delete the quarantined originals, undo a remediation and save the report. Each button runs the same CLI command in the background, so every check above still applies. The UI doesn't mount disks or ask for root: mount the volume yourself, and start `serve` with sudo only if a write step says it can't tell whether the volume is clean. `--skip-volume-check`, `undo --force` and `--exclusions` are CLI-only on purpose.

## Limits

- The signature check only trusts Microsoft. Other vendors' software is still only cleared by an allowlist, and NSRL RDS 2026.03 covered about 44% of the files on a September 2026 Windows 11 build. Revocation isn't checked, and nested (dual) signatures aren't followed.
- AppInit_DLLs and BootExecute changes are reported but left for a person. WMI subscriptions, COM hijacks and browser extensions aren't covered.
- Files over 200 MB (`--big-file`) are hashed and signature-checked in full, but YARA only searches their first and last 64 MB, or a Windows program without whatever was appended to it, and TLSH skips them. They're marked `scan:partial` and counted in the summary. In `--windows` mode files over 4 GB are skipped and counted (`--max-size`).
- Scans use one core unless you pass `--jobs N` (`0` = one worker per core). Workers are forked after the rules and catalog index are loaded, so they share that memory, but each still needs its own working memory, and with a big rule set like YARA Forge that adds up. MalwareBazaar lookups stay at two at a time across all workers.
- It's an offline cleaner. It does nothing for a running system beyond scanning files.

See `docs/architecture.md` for how the code is laid out, and `docs/threat-model.md` for what the tool trusts and what it doesn't.

## License

Apache-2.0. See `LICENSE` and `NOTICE`. Third-party YARA rules and NIST's NSRL data are not part of this repository and keep their own terms.
