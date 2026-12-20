# Architecture

How the code is laid out and how the pieces depend on each other. For what the tool trusts and what it doesn't, see `threat-model.md`.

## Layers

```mermaid
flowchart TB
    subgraph in[Ways in]
        cli[cli.py<br/>every command]
        web[web.py<br/>local browser UI]
        jobs[jobs.py<br/>runs the CLI for the UI]
    end
    subgraph steps[Cleanup steps]
        offline[offline] --- quarantine[quarantine] --- autoruns[autoruns] --- remediate[remediate] --- report[report]
    end
    subgraph engine[Scan engine]
        core[core.py<br/>evidence to verdict]
        checks[checks/<br/>allowlist, signature, YARA, hash, TLSH]
        bloom[bloom.py<br/>allowlist filters]
    end
    subgraph disk[On disk]
        case[Case folder<br/>records, archives, report]
        vol[Windows volume<br/>ro to look, rw to fix]
    end
    web --> jobs --> cli
    in --> steps --> engine --> disk
```

Four rules hold the design together:

1. The CLI is the only thing that does work. The web UI never reads or writes a Windows disk itself: every button becomes a `jobs.py` child process running `python -m cgscan.cli ...`, so the browser goes through exactly the checks a terminal does.
2. The cleanup steps run in a fixed order, and each one leaves a plaintext record in the case folder. The next step, the report and the UI read those records to know what happened. Nothing important lives only in memory.
3. The scan engine knows nothing about Windows. `core.py` and `checks/` rate files and nothing else, which is why the same engine runs on an offline Windows disk and on a Linux server through Wazuh.
4. Anything that writes is gated, in the CLI and the UI alike: read-write mount, clean NTFS volume, not hibernated, a verified backup, and a typed confirmation word.

## Files

```
cybergrind-scanner/
├── cgscan/
│   ├── cli.py                   entry point: scan, quarantine, remediate, report, serve
│   ├── core.py                  Verdict and Property: checks add evidence, highest weight wins
│   ├── config.py                small .env loader
│   ├── bloom.py                 memory-mapped Bloom filters for allowlists
│   ├── authenticode.py          PE hash, PKCS#7 and catalog parsing, chain to pinned roots
│   ├── roots/microsoft.pem      the Microsoft root certificates the signature check trusts
│   ├── checks/
│   │   ├── allowlist_check.py   known-good hashes; can lower PUP/Suspicious, never Malware
│   │   ├── signature_check.py   Microsoft signatures, embedded or via CatRoot catalogs
│   │   ├── yara_check.py        YARA rules; rule metadata sets the verdict
│   │   ├── hash_check.py        MalwareBazaar lookup by SHA-256 (needs CGSCAN_MB_KEY)
│   │   └── fuzzy_check.py       TLSH similarity to known-bad samples
│   ├── bigfile.py               bounded YARA pieces for large files; padding cut off programs
│   ├── ntfs.py                  small read-only NTFS reader for unmounted partitions
│   ├── volumes.py               finds the Windows partition; clean, dirty, hibernated or locked
│   ├── mounts.py                volumes mount / unmount: ntfs3, read-only unless asked
│   ├── offline.py               Windows volume walk, C:\ paths, volume state check
│   ├── quarantine.py            encrypted archive; list, restore, remove
│   ├── autoruns.py              what starts with Windows, from offline hives, tasks, Startup folders
│   ├── remediate.py             removes that persistence with hivex; backup, plan fingerprint, undo
│   ├── report.py                one self-contained HTML report per case
│   ├── web.py                   local UI on 127.0.0.1; token, CSRF, CSP
│   └── jobs.py                  background CLI jobs for the UI; one job per volume
├── tests/                       pytest suite; two tests need a real volume (CGSCAN_TEST_VOLUME)
├── rules/                       demo.yar (EICAR) and a TLSH list example
├── scripts/                     build the NSRL allowlist, your own allowlist, a compiled YARA set
├── live/                        builds a bootable USB stick with the scanner and an encrypted case partition
├── docs/                        this file, the threat model, the NSRL build runbook
└── wazuh/                       real-time and nightly scanning on a Linux server with Wazuh
```

Kept out of git on purpose: `.env` (keys and settings), `data/` (allowlist `.bloom` files and local archives), `samples/` (test hive copies and signed Windows files), `rules/vendor/` (YARA Forge, which keeps its own licences) and case folders, which live wherever `--case` points.

## Modules

### Scan engine

`core.py` holds the whole verdict model. A `ScanResult` collects `Property` objects, each saying which verdict it argues for (Clean, PUP, Suspicious, Malware). The result's verdict is the highest weight, with one exception: an `allowlist:` property turns PUP or Suspicious into Clean but never touches Malware, because allowlists like NSRL include offensive tools and even the EICAR test file.

`checks/` are independent. Each has a `name`, a `run(path)` that returns properties, and `network = True` if it calls out (only the MalwareBazaar check). `cli.scan_files` runs them in order and skips network checks for allowlisted files during full-disk scans. With `--jobs N` it forks N workers after calling each check's optional `prepare()` (the signature check loads its catalog index there), so workers inherit the loaded rules instead of building their own; results come back in the original order, and a shared semaphore keeps network lookups at two at a time.

`bloom.py` maps allowlist files read-only, so the 1.5 GB NSRL filter costs about 30 MB of memory.

`authenticode.py` verifies Windows code signatures without a network connection. It hashes a PE file the way Authenticode does, checks the PKCS#7 signature and its timestamp, and follows the certificate chain to a root in `roots/microsoft.pem`. The roots' SHA-256 fingerprints are also pinned in the code, so editing the PEM file alone can't add one. On a Windows volume it also loads every catalog in `System32\CatRoot`, because most system files have no signature of their own and are listed in a signed catalog instead. `checks/signature_check.py` turns the result into an `allowlist:authenticode` property for Microsoft-signed files. It rates a file Suspicious when its signature verifies but no longer matches the file, or when a certificate names Microsoft without chaining to a Microsoft root. The ASN.1 is read by a small DER parser in the module, so the only extra dependency is `cryptography`.

### Offline Windows volumes

`offline.py` walks a mounted Windows volume without following junctions, skips pagefile, hiberfil and System Volume Information, and turns Linux paths into `C:\` paths for reports. `volume_state()` decides whether the NTFS volume is safe to write: a read-write ntfs3 mount without `force` is clean by construction (ntfs3 refuses dirty volumes); otherwise it reads the dirty bit from `$Volume` and checks that the journal (`$LogFile`) was closed, both straight off the device. After a power cut often only the journal shows it.

`volumes.py` answers the same question before anything is mounted. It goes through the block devices in `/sys/class/block` and uses `ntfs.py` to look for `Windows\System32\config\SOFTWARE`, the dirty bit, an open journal and a hibernation image in `hiberfil.sys`. `ntfs.py` opens devices read-only and has no write code. It only reports: the checks that guard writes run again on the mounted volume.

`mounts.py` is the only module that mounts anything, and only from the command line. It reads the partition again right before mounting, allows read-write only if it was closed cleanly and isn't hibernated, always uses ntfs3, and undoes the mount if the result isn't what was asked for. The web UI can't reach it.

### Quarantine

`quarantine.py` copies flagged files into an AES-256 zip with opaque entry names and an encrypted manifest, reads each copy back to check its hash, and logs every later action (removed, restored) to a plaintext `.log.jsonl` next to the archive. It never acts on registry hives, shell history, search indexes or System32: a match there is almost always a string, not a program.

### Autoruns

`autoruns.py` reads Run keys, services, drivers, Winlogon, IFEO, AppInit, BootExecute, scheduled tasks (XML and TaskCache), Startup folders and Defender exclusions from the offline hives with regipy. Dirty hives get their transaction logs replayed into a temp copy first. Every entry records where it lives (hive, key, value, or task path) and is linked to the verdict of the file it launches. `annotate_signatures` then asks the signature check who signed each target, so the report can show a Microsoft-signed program next to an unsigned one; an unsigned program in a user-writable folder makes the entry noteworthy.

### Remediation

`remediate.py` turns autoruns linked to Malware into a plan: delete a Run value, delete a task and its TaskCache keys, disable a service, remove a Defender exclusion. Each hive is copied out, replayed if dirty, edited with hivex, re-read with regipy, backed up with its logs into an encrypted archive, then written back in place so it keeps its NTFS permissions. `--expect-plan` refuses to apply anything unless a fresh plan has the same fingerprint as the one that was reviewed. `remediate undo` restores every byte.

hivex's Python bindings only come from distro packages, so applying a plan needs a Linux system that has them (Debian: `python3-hivex`). Planning (`--dry-run`) works anywhere.

### Report

`report.py` builds one HTML page per case from the plaintext records alone, so it never needs an archive password. Every value from the scanned machine is escaped, and the page's Content-Security-Policy allows no scripts, images or network access.

### Web UI and jobs

`web.py` serves case folders on 127.0.0.1 only, with a per-run token, a Host-header check, a CSRF token plus Origin check on every form, and no JavaScript. `jobs.py` starts each action as a child process with no terminal (the UI passes `--yes` after its own confirmation), passes the archive password only through the child's environment, keeps one job per volume with a lock file, and writes a log and a JSON record per job into the case folder.

## A case folder

```
~/cases/laptop1/
├── scan-<time>.json             scan results, autoruns, volume state
├── plans/plan-<time>.json       remediation plans and their fingerprints
├── remediate-<time>.json        what remediation changed
├── quarantine/cgq-<time>.zip    encrypted copies of flagged files (+ .log.jsonl)
├── remediation/cgr-<time>.zip   encrypted hive and file backups (+ .log.jsonl)
├── jobs/<id>.json, <id>.log     one record and log per UI job
└── report.html
```

Everything except the two kinds of `.zip` is plaintext, readable without a password, and created with mode 0600 in 0700 folders.
