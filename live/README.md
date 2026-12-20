# Live USB stick

Boots a PC into a small Debian system with the scanner ready to use, without starting Windows and without touching the PC's disks until you say so.

- **System partition** (about 400 MB): the boot loader and a read-only system image. Nothing on it is secret, and it's never written to while running.
- **Case partition** (the rest): encrypted with LUKS. Case folders, quarantine archives, allowlists and extra rules live here.

It boots with UEFI, Secure Boot or an old BIOS, on 64-bit PCs. You need 2 GB of RAM, more if you use a big rule set.

## Build the image

On a throwaway Debian 13 VM with about 10 GB free, as root. Commit your changes first: the image holds the last commit.

```sh
sudo apt install debootstrap squashfs-tools mtools fdisk grub-common git python3
git clone https://github.com/thestrad031487/cybergrind-scanner
sudo cybergrind-scanner/live/build.sh cgscan-live.img
```

This also writes `cgscan-live.img.sha256`. The image contains no keys, no allowlists and no third-party rules. `/etc/cgscan-build` inside it lists every package version. It's a snapshot: rebuild it now and then to pick up security fixes. It uses Debian's standard kernel, because the backports kernel no longer includes ntfs3.

## Write the stick

On any Linux machine with `cryptsetup`:

```sh
lsblk -o NAME,SIZE,MODEL,TRAN                      # find the stick
sudo live/make-stick.sh write cgscan-live.img /dev/sdX
sudo live/make-stick.sh data /dev/sdX nsrl.bloom rules.yarc
```

`write` erases the stick. It refuses anything that isn't a USB disk or is in use, shows you what's on it, and asks you to type the device name. If you lose the passphrase, the cases on the stick are gone.

`data` copies allowlists (`*.bloom`, all of them are used) and one compiled YARA set (`*.yarc`). Compiled rules only load in the same YARA version that made them. If scans on the stick fail with a YARA error, compile the set again with the version listed in `/etc/cgscan-build`.

## Use it

Shut the PC down, plug the stick in, and pick it in the PC's boot menu. At the prompt, type the passphrase.

```sh
sudo cgscan volumes                        # find the Windows partition
sudo cgscan volumes mount                  # read-only, at /mnt/win
cgscan /mnt/win --windows --autoruns-only --case ~/cases/laptop1
```

From there it's the same as "Cleaning an offline Windows disk" in the main README, with `cgscan` instead of `.venv/bin/python -m cgscan.cli`. When you're done: `sudo cgscan volumes unmount`, then `sudo poweroff`.

- **Save to `~/cases`.** Everything else is in memory and disappears at power-off.
- **BitLocker:** `sudo cryptsetup open --type bitlk --readonly /dev/sdX3 win`, type the recovery key, then `sudo cgscan volumes mount /dev/mapper/win`.
- **The network is off.** For MalwareBazaar lookups with a wired connection, put the key in `/cases/cgscan.env` and run `sudo systemctl start systemd-networkd systemd-resolved`. Think first about whether you want that PC's network.
- **The clock** can be off by your UTC offset, because Windows keeps local time in the PC's clock.

## Keep the stick trustworthy

Only plug it in while the PC is off. If the stick is in when Windows runs, malware there could change the system partition. To check it from a clean Linux machine:

```sh
sudo live/make-stick.sh verify cgscan-live.img /dev/sdX
```

This compares the stick with the image byte for byte. Keep the image somewhere you trust. Secure Boot only covers the boot loader and the kernel, not the rest of the system, so it doesn't replace this check.

## What it doesn't do to the PC

There's no LVM, RAID or automount software on it, swap and resume from disk are off, and it finds its own stick by exact partition ID instead of looking through the PC's disks. It has no NTFS driver except the kernel's. The only thing that mounts a disk is `cgscan volumes mount`.
