# Threat model

What cybergrind-scanner protects, what it assumes, and where it stops. Written for anyone deciding whether to run it on a machine they care about, and for anyone reviewing the code.

## What it's for

Cleaning a Windows machine that may be infected, from outside: the Windows disk is mounted on a Linux system the operator controls (a boot USB, a VM host, a forensics box). It also scans ordinary Linux folders.

## Who's who

- The operator runs the tool, owns or has permission to work on the machine, and controls the Linux host.
- The attacker controlled the Windows machine before the scan. Assume they could write any file, registry value or task on it, knew this tool exists, and shaped their files to attack it.
- MalwareBazaar (abuse.ch) answers hash lookups if the operator supplies an API key.

## What it protects

1. The Linux host the tool runs on. A hostile disk must not lead to code execution or file writes outside the case folder.
2. The Windows install being cleaned. A cleanup must not leave it unbootable or lose data, and every change must be reversible.
3. The operator's judgment. The tool must not hide malware (false clean) or mislead about what it changed.
4. Privacy of the scanned machine. Files and their contents stay local.

## Trust boundaries

Everything read from the scanned disk is hostile input: file contents, file and folder names, registry hives, transaction logs, task XML, `.lnk` files and the NTFS structures themselves.

The Linux host, the tool's code, its Python dependencies, the YARA rules and the allowlists are trusted. If those are compromised, nothing below helps.

## Threats and what the code does about them

### Parsing hostile data

- Registry hives are parsed with regipy, which is pure Python, so a malformed hive raises an exception instead of corrupting memory. Each key is read inside its own error handler, so one bad key doesn't stop the rest.
- Task XML goes through defusedxml with DTDs refused, which blocks entity-expansion and external-entity tricks. Files over 4 MB are skipped.
- `.lnk` files are parsed only if LnkParse3 is installed, capped at 1 MB, and any failure is reported rather than trusted.
- The NTFS reader behind `volumes` and the dirty-flag check is pure Python and opens devices read-only. It checks the boot sector signature and geometry, applies record fixups, and limits every loop and allocation. A torn or forged structure fails with an error instead of a guess, and a volume whose state can't be read is never reported as safe to clean.
- YARA and TLSH run inside their own libraries. YARA is C code and is the most exposed component here: keep yara-python current.
- hivex (C) only ever opens a copy that regipy has already parsed and verified, never the original from the disk.
- Code signatures and catalogs go through a small DER parser that checks every length against its parent; certificates are parsed by `cryptography`. Any exception while reading a file's signature marks it unverified instead of stopping the scan. A fuzz run over 9,000 corrupted signed files found nothing that got past that.

### Escaping the volume

- The walker never follows symlinks or junctions. Registry paths are resolved case-insensitively one folder at a time, refusing any link or `..`.
- Before deleting or restoring anything (quarantine remove and restore, remediate undo), the real path must sit inside the volume. A junction swapped in after the scan, pointing at the host, is refused. Tests plant one to check.
- Files are opened with `O_NOFOLLOW` when quarantining and hashing.
- Quarantine and remediation archives can't be written inside the volume being scanned.

### Hostile names in output

- File names and registry values end up in the terminal, JSON and the HTML report. The report escapes every value and carries a Content-Security-Policy that allows no scripts, images or network access, so a file called `<script>...</script>.exe` stays text. This is covered by a test.

### Making Windows unbootable or losing data

- Nothing is written to a read-only mount, a hibernated volume, or an NTFS volume marked dirty. If the dirty flag can't be read, the tool refuses unless the operator passes `--skip-volume-check`.
- `volumes mount` is read-only by default and refuses `--rw` for a volume that is dirty, hibernated or unreadable. It never forces a mount and never falls back to ntfs-3g. Volumes are mounted `nosuid,nodev,noexec`, readable only by the operator.
- Hives are edited on a copy after replaying their transaction logs, re-verified by a second parser, and written back in place so the file keeps its NTFS permissions. Stale logs are emptied so Windows can't replay them over the edit.
- Originals of every hive, log and deleted file go into an encrypted archive that is read back and hash-checked before the first write. `remediate undo` restores them byte for byte, and refuses if Windows has changed the hives since.
- Quarantine copies first and deletes later, in a separate step, and only if the file on disk still has the hash that was quarantined.
- Each destructive step prints its plan and needs a typed confirmation, or an explicit `--yes`.

### False clean

- Allowlists can only lower PUP or Suspicious to Clean, never Malware. NSRL ("shipped in some package") contains offensive tools and the EICAR file, so it's not a safety list.
- A Microsoft signature is treated as an allowlist hit, with the same limit. Revocation can't be checked offline, so a stolen and later revoked Microsoft certificate would still pass. Only chains to the pinned Microsoft roots count. Third-party drivers signed through WHQL and certificates from Microsoft's identity-verified signing service are left out, because both have been used to sign malicious code.
- A catalog only counts if Microsoft signed it, so dropping a `.cat` file into CatRoot gets an attacker nothing.
- A scan where any check errored reports exit code 2, not 0.
- The scanner doesn't act on matches inside system databases or shell history (registry hives, PSReadLine history, Windows Search index, System32). Those almost always contain the string, not the program, and deleting them breaks Windows.
- Padding a file past a size limit is a known evasion trick, so big files aren't skipped. Above 200 MB, YARA searches the start and end of the file, or, for a Windows program, the program with its appended padding cut off, so rules with a `filesize` condition see its real size. Those results are marked `scan:partial`. Only files over the hard cap (4 GB in `--windows` mode) are skipped, and they're counted.
- Reading a file never loads it whole into memory: hashes and signatures are read in 1 MB chunks, YARA gets one piece of at most 64 MB at a time, and a certificate table claiming more than 8 MB is refused.

### Archives

- Quarantine and remediation archives use AES-256 (WinZip AES via pyzipper). Entry names inside are opaque numbers and the manifest is encrypted, so the archive doesn't list the original file names in plaintext.
- The password comes from a hidden terminal prompt or `CGSCAN_QUARANTINE_PASS` in `.env`, never from the command line. New archives need 12+ characters.
- Archives and logs are created mode 0600 in 0700 folders.
- The sidecar `.log.jsonl` files are plaintext. They hold paths, hashes and timestamps, not file contents.

### Network and privacy

- The only network traffic is the MalwareBazaar lookup, and only with the operator's own key. It sends SHA-256 hashes, never files. For full-disk scans, allowlisted files skip the lookup.
- Nothing is uploaded anywhere else.

## Out of scope

- A compromised Linux host, Python environment, YARA rules or allowlists.
- Live systems: rootkits that hide from the running OS are fine, because the tool reads the disk offline, but anything that lives only in memory, firmware or the boot chain isn't seen.
- Encrypted volumes (BitLocker) must be unlocked first. The tool sees what the mount shows.
- Persistence it doesn't model yet: WMI subscriptions, COM hijacks, browser extensions. AppInit_DLLs and BootExecute are reported but not changed.
- Detection quality. A clean result means none of these checks matched, not that the machine is safe.

## Known gaps

- The live stick's system partition isn't encrypted or signed as a whole. Secure Boot covers the boot loader and kernel only. If the stick is plugged into a running, infected PC, malware could change it. `live/make-stick.sh verify` finds that, but only if you run it from a clean machine.
- If an unclean volume is mounted read-write with ntfs-3g, the driver resets the journal before this tool runs, so the volume looks clean. Run `volumes` before mounting, and use ntfs3.
- The signature check doesn't check revocation, doesn't follow nested (dual) signatures, and trusts no publisher except Microsoft.
- YARA doesn't search the middle of files over 200 MB, except for Windows programs, where the whole program is searched and only appended data is left out. Files over 4 GB are skipped in `--windows` mode.
- regipy's transaction-log replay leaves a stale header checksum; the tool fixes it before hivex sees the file. If regipy fixes this upstream the workaround is harmless.
