#!/bin/bash
# Build the cgscan live image. Run as root in a throwaway Debian 13 VM: it
# works in a chroot with /dev bound in, so a container usually won't do.
#
#   sudo live/build.sh [OUTPUT.img]
#
# Uses the committed state of this repo. The image holds no allowlists, no
# third-party YARA rules and no keys. live/make-stick.sh writes it to a stick.
set -euo pipefail

SUITE=${SUITE:-trixie}
MIRROR=${MIRROR:-http://deb.debian.org/debian}
SECURITY=${SECURITY-http://security.debian.org/debian-security}
COMPONENTS="${COMPONENTS:-main}"
KERNEL=${KERNEL:-linux-image-amd64}
# The standard kernel, not the one from backports: that one has no ntfs3 since
# 7.1.7 (Debian bug 1145141). Its new "ntfs" driver hasn't been tested here.
KERNEL_SUITE=${KERNEL_SUITE:-}
EXTRA_CMDLINE=${EXTRA_CMDLINE:-}
EXTRA_ROOTFS=${EXTRA_ROOTFS:-}                  # a folder copied over the system, for testing

die() { echo "error: $*" >&2; exit 2; }
say() { echo "== $*"; }

[ "$(id -u)" = 0 ] || die "run this as root"
REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT=$(realpath -m "${1:-cgscan-live.img}")
[ ! -e "$OUT" ] || die "$OUT already exists"
. /etc/os-release
[ "${VERSION_CODENAME:-}" = "$SUITE" ] || die "this machine isn't $SUITE. The boot loaders come from it, so it has to match the image"
for c in debootstrap mksquashfs mformat sfdisk grub-mkimage git python3; do
	command -v $c >/dev/null || die "$c is missing. apt install debootstrap squashfs-tools mtools fdisk grub-common git python3"
done
GIT=(git -c "safe.directory=*" -C "$REPO")
COMMIT=$("${GIT[@]}" rev-parse --short HEAD)
[ -z "$("${GIT[@]}" status --porcelain)" ] || echo "note: uncommitted changes are NOT in the image"

WORK=$(mktemp -d /var/tmp/cgscan-live.XXXXXX)
R=$WORK/root
cleanup() {
	set +e
	for m in "$R/dev/pts" "$R/dev" "$R/proc" "$R/sys"; do mountpoint -q "$m" && umount "$m"; done
	# Never delete through a mount that didn't come off.
	if grep -q " $WORK/" /proc/self/mounts; then
		echo "still mounted under $WORK, not deleting it" >&2
	else
		rm -rf --one-file-system "${WORK:?}"
	fi
}
trap cleanup EXIT

say "base system ($SUITE)"
debootstrap --variant=minbase "$SUITE" "$R" "$MIRROR"
{
	echo "deb $MIRROR $SUITE $COMPONENTS"
	echo "deb $MIRROR $SUITE-updates $COMPONENTS"
	[ -z "$SECURITY" ] || echo "deb $SECURITY $SUITE-security $COMPONENTS"
	[ -z "$KERNEL_SUITE" ] || echo "deb $MIRROR $KERNEL_SUITE $COMPONENTS"
} > "$R/etc/apt/sources.list"
mount -t proc proc "$R/proc"
mount -t sysfs sysfs "$R/sys"
mount --bind /dev "$R/dev"
mount --bind /dev/pts "$R/dev/pts"
cp -L --remove-destination /etc/resolv.conf "$R/etc/resolv.conf"
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d"
chmod 755 "$R/usr/sbin/policy-rc.d"
in_root() { chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@"; }
add() { in_root apt-get install -y -q --no-install-recommends "$@"; }

say "packages"
in_root apt-get update -q
in_root apt-get -y -q dist-upgrade
# No lvm2, mdadm, udisks2 or ntfs-3g: nothing that activates, assembles or
# mounts disks by itself, and no NTFS driver but the kernel's.
add systemd-sysv udev kmod dbus sudo initramfs-tools zstd \
	cryptsetup-bin dmsetup e2fsprogs fdisk less nano ca-certificates iproute2 systemd-resolved \
	python3 python3-venv python3-hivex libmagic1t64 console-setup
cp -r "$REPO/live/rootfs/." "$R/"        # before the kernel, so its initramfs has our boot script
[ -z "$EXTRA_ROOTFS" ] || cp -r "$EXTRA_ROOTFS/." "$R/"
chown -R 0:0 "$R/etc/sudoers.d" "$R/etc/initramfs-tools" "$R/etc/systemd" "$R/etc/profile.d" "$R/usr/local"
chmod 440 "$R/etc/sudoers.d/cgscan"
# shellcheck disable=SC2086
if [ -n "$KERNEL_SUITE" ]; then add -t "$KERNEL_SUITE" $KERNEL; else add $KERNEL; fi
KVER=$(find "$R/lib/modules" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort -V | tail -n 1)
[ -n "$(find "$R/lib/modules/$KVER" -name 'ntfs3.ko*')" ] || die "kernel $KVER has no ntfs3 driver: $(grep -h "^CONFIG_NTFS" "$R/boot/config-$KVER" | xargs)"

echo "kernel $KVER: $(grep -h "^CONFIG_NTFS" "$R/boot/config-$KVER" | xargs)"

say "scanner ($COMMIT)"
mkdir -p "$R/opt/cgscan"
"${GIT[@]}" archive HEAD | tar -x -C "$R/opt/cgscan"
echo "$COMMIT" > "$R/opt/cgscan/COMMIT"
in_root dpkg-query -W -f '${Package}\n' | sort > "$WORK/keep"
add build-essential python3-dev libmagic-dev
in_root python3 -m venv --system-site-packages /opt/cgscan/.venv
in_root /opt/cgscan/.venv/bin/pip install -q --no-cache-dir -r /opt/cgscan/requirements.txt
in_root sh -c 'echo /opt/cgscan > "$(/opt/cgscan/.venv/bin/python -c "import site; print(site.getsitepackages()[0])")/cgscan.pth"'
in_root dpkg-query -W -f '${Package}\n' | sort > "$WORK/now"
mapfile -t BUILD_ONLY < <(comm -13 "$WORK/keep" "$WORK/now")
in_root apt-get purge -y -q "${BUILD_ONLY[@]}" >/dev/null
in_root /opt/cgscan/.venv/bin/python -c 'import cgscan.cli, cgscan.mounts, hivex, regipy, cryptography, yara, tlsh, magic, pyzipper, LnkParse3'

say "live settings"
in_root useradd -m -u 1000 -s /bin/bash cgscan
in_root passwd -q -l root
mkdir -p "$R/cases" "$R/mnt/win"
ln -s /cases/cases "$R/home/cgscan/cases"
ln -s /cases/data "$R/opt/cgscan/data"   # allowlists and loose archives live on the encrypted partition
ln -s /cases/cgscan.env "$R/opt/cgscan/.env"
echo cgscan-live > "$R/etc/hostname"
echo '127.0.0.1 localhost cgscan-live' > "$R/etc/hosts"
: > "$R/etc/fstab"
: > "$R/etc/machine-id"
mkdir -p "$R/etc/systemd/journald.conf.d"
printf '[Journal]\nStorage=volatile\n' > "$R/etc/systemd/journald.conf.d/live.conf"
# Offline until asked: nothing listens, nothing connects.
for u in systemd-networkd.service systemd-networkd.socket systemd-resolved.service; do
	in_root systemctl disable -q "$u"
done
in_root systemctl mask -q systemd-networkd-wait-online.service apt-daily.timer apt-daily-upgrade.timer \
	fstrim.timer e2scrub_all.timer
in_root update-initramfs -u -k "$KVER"
{
	echo "cgscan $COMMIT, $SUITE, kernel $KVER"
	in_root dpkg-query -W
	in_root /opt/cgscan/.venv/bin/pip freeze --local
} > "$R/etc/cgscan-build"
in_root apt-get clean
in_root find /var/lib/apt/lists /var/log -type f -delete
rm -f "$R/usr/sbin/policy-rc.d" "$R/etc/resolv.conf"
ln -s /run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"
for m in dev/pts dev proc sys; do umount "$R/$m"; done

say "system image"
mkdir -p "$WORK/boot"
mv "$R/boot/vmlinuz-$KVER" "$WORK/boot/vmlinuz"
mv "$R/boot/initrd.img-$KVER" "$WORK/boot/initrd.img"
mksquashfs "$R" "$WORK/boot/root.squashfs" -comp zstd -noappend -quiet -no-progress
[ "$(stat -c %s "$WORK/boot/root.squashfs")" -lt $((4 * 1024 ** 3 - 1)) ] || die "system image is over FAT32's 4 GB limit"

say "boot loaders"
# Unpacked, not installed, so the build machine's own boot setup isn't touched.
mkdir "$WORK/debs" "$WORK/grub"
(cd "$WORK/debs" && apt-get download -q shim-signed grub-efi-amd64-signed grub-pc-bin)
for d in "$WORK"/debs/*.deb; do dpkg-deb -x "$d" "$WORK/grub"; done
SHIM=$(find "$WORK/grub/usr/lib/shim" -name 'shimx64.efi.signed*' | sort | head -n 1)
GRUB=$WORK/grub/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed
[ -f "$SHIM" ] && [ -f "$GRUB" ] || die "signed boot loaders not found"

MB=$(( $(du -sm "$WORK/boot" | cut -f1) + 100 ))
truncate -s $((MB + 4))M "$OUT"
sfdisk -q "$OUT" <<T
label: gpt
start=1MiB, size=1MiB, type=21686148-6449-6E6F-744E-656564454649, name=CGSCAN_BIOS
start=2MiB, size=${MB}MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=CGSCAN_LIVE
T
PARTUUID=$(sfdisk --part-uuid "$OUT" 2 | tr A-F a-f)
E=$WORK/esp
mkdir -p "$E/live" "$E/EFI/BOOT" "$E/EFI/$ID" "$E/boot/grub"
mv "$WORK"/boot/* "$E/live/"
cp "$SHIM" "$E/EFI/BOOT/BOOTX64.EFI"
cp "$GRUB" "$E/EFI/BOOT/grubx64.efi"
cat > "$E/boot/grub/grub.cfg" <<T
set timeout=5
search --no-floppy --set=root --file /live/cgscan-$PARTUUID
set args="boot=cgscan cgscan.partuuid=$PARTUUID ro noresume systemd.gpt_auto=0 systemd.swap=0 $EXTRA_CMDLINE"
menuentry "cybergrind-scanner live ($COMMIT)" {
	linux /live/vmlinuz \$args quiet
	initrd /live/initrd.img
}
menuentry "cybergrind-scanner live (safe graphics)" {
	linux /live/vmlinuz \$args nomodeset
	initrd /live/initrd.img
}
T
: > "$E/live/cgscan-$PARTUUID"
cp "$E/boot/grub/grub.cfg" "$E/EFI/$ID/grub.cfg"     # where the signed GRUB looks
export MTOOLS_SKIP_CHECK=1
mformat -i "$OUT@@2M" -F -v CGSCAN_LIVE -T $((MB * 2048)) ::
mcopy -i "$OUT@@2M" -s "$E"/* ::/

# Old PCs without UEFI: GRUB in the MBR and in its own small partition.
echo "search --no-floppy --set=root --file /live/cgscan-$PARTUUID
set prefix=(\$root)/boot/grub" > "$WORK/bios.cfg"
BIOS=$WORK/grub/usr/lib/grub/i386-pc
grub-mkimage -O i386-pc -d "$BIOS" -p /boot/grub -c "$WORK/bios.cfg" -o "$WORK/core.img" \
	biosdisk part_gpt fat search search_fs_file normal linux configfile echo test all_video
python3 - "$OUT" "$BIOS/boot.img" "$WORK/core.img" <<'P'
import struct, sys
out, boot, core = sys.argv[1], open(sys.argv[2], "rb").read(), bytearray(open(sys.argv[3], "rb").read())
start = 2048                                        # the CGSCAN_BIOS partition
core += bytes(-len(core) % 512)
assert len(boot) == 512 and len(core) <= 1 << 20
struct.pack_into("<QH", core, 0x1F4, start + 1, len(core) // 512 - 1)   # where the rest of core.img is
mbr = bytearray(boot[:440])                         # past this is the partition table
struct.pack_into("<Q", mbr, 0x5C, start)            # where core.img starts
mbr[0x66:0x68] = b"\x90\x90"                        # trust the BIOS's drive number (as grub-install does)
with open(out, "r+b") as f:
    f.write(mbr)
    f.seek(start * 512)
    f.write(core)
P
sync "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
say "done: $OUT ($(du -h --apparent-size "$OUT" | cut -f1)), cgscan $COMMIT, kernel $KVER"
