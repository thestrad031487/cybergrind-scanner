#!/bin/bash
# Write the cgscan live image to a USB stick and add an encrypted case partition.
#
#   sudo live/make-stick.sh write IMAGE /dev/sdX       erase the stick and set it up
#   sudo live/make-stick.sh data /dev/sdX FILE...      copy allowlists (.bloom) and compiled rules (.yarc)
#   sudo live/make-stick.sh verify IMAGE /dev/sdX      is the system part still exactly the image?
#
# `write` destroys everything on the stick, refuses anything that isn't a USB
# disk, and asks you to type the device name first.
set -euo pipefail

MAPPER=cgscan-stick
die() { echo "error: $*" >&2; exit 2; }
usage() { sed -n '2,10s/^# \{0,1\}//p' "$0"; exit 2; }

[ $# -ge 1 ] || usage
CMD=$1
shift
[ "$(id -u)" = 0 ] || die "run this as root"

check_disk() {      # a whole USB disk, with nothing on it in use
	DEV=$(realpath -e "$1") || die "$1 doesn't exist"
	[ -b "$DEV" ] || die "$DEV isn't a block device"
	[ "$(lsblk -dnro TYPE "$DEV")" = disk ] || die "$DEV isn't a whole disk (give /dev/sdX, not a partition)"
	[ "$(lsblk -dnro TRAN "$DEV")" = usb ] || die "$DEV isn't a USB disk"
	if lsblk -nro MOUNTPOINTS "$DEV" | grep -q .; then die "something on $DEV is mounted; unmount it first"; fi
	if lsblk -nro TYPE "$DEV" | grep -qvE '^(disk|part)$'; then die "something on $DEV is in use (encryption, LVM or RAID)"; fi
}

part() {            # path of the partition with this name on $DEV
	lsblk -nrpo NAME,PARTLABEL "$DEV" | awk -v n="$1" '$2 == n {print $1; exit}'
}

MNT=
close_cases() {
	if [ -n "$MNT" ]; then
		if mountpoint -q "$MNT"; then umount "$MNT"; fi
		rmdir "$MNT"
		MNT=
	fi
	if [ -e /dev/mapper/$MAPPER ]; then cryptsetup close $MAPPER; fi
}

open_cases() {
	[ ! -e /dev/mapper/$MAPPER ] || die "/dev/mapper/$MAPPER is already open"
	trap close_cases EXIT
	cryptsetup open --type luks2 "$1" $MAPPER
}

mount_cases() {
	MNT=$(mktemp -d)
	mount -t ext4 -o nosuid,nodev,noexec /dev/mapper/$MAPPER "$MNT"
}

case "$CMD" in
write)
	[ $# = 2 ] || usage
	IMG=$(realpath -e "$1") || die "$1 doesn't exist"
	if [ -f "$IMG.sha256" ]; then
		(cd "$(dirname "$IMG")" && sha256sum -c --quiet "$(basename "$IMG").sha256") || die "the image doesn't match its checksum"
	else
		echo "note: no $IMG.sha256, so the image wasn't checked"
	fi
	check_disk "$2"
	NEED=$(( $(stat -c %s "$IMG") + (2 << 30) ))
	[ "$(blockdev --getsize64 "$DEV")" -ge $NEED ] || die "$DEV is too small: the image plus 2 GB for cases is $((NEED >> 20)) MB"
	echo "This ERASES the whole disk:"
	echo
	lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,LABEL,PARTLABEL "$DEV"
	echo
	read -r -p "Type $(basename "$DEV") to erase it: " ANSWER
	[ "$ANSWER" = "$(basename "$DEV")" ] || die "not confirmed, nothing was changed"
	check_disk "$DEV"

	echo "== writing the system"
	wipefs -aq "$DEV"
	dd if="$IMG" of="$DEV" bs=4M conv=fsync status=progress
	sfdisk -q --relocate gpt-bak-std "$DEV"
	# LUKS partition in the space that's left, aligned to 1 MiB
	echo "type=CA7D7CCB-63ED-4C53-861C-1742536059CC, name=CGSCAN_CASES" | sfdisk -q --append "$DEV"
	udevadm settle
	CASES=$(part CGSCAN_CASES)
	[ -b "$CASES" ] || die "the case partition didn't show up; unplug the stick, plug it in and try again"

	echo "== encrypting the case partition"
	echo "Choose a long passphrase. Without it the cases can't be recovered."
	# Memory capped at 512 MB so an old PC can still unlock it.
	cryptsetup luksFormat --batch-mode --verify-passphrase --type luks2 --pbkdf-memory 524288 \
		--label cgscan-cases "$CASES"
	echo "Once more, to open it:"
	open_cases "$CASES"
	mkfs.ext4 -q -m 0 -L cgscan-cases /dev/mapper/$MAPPER
	mount_cases
	mkdir "$MNT/cases" "$MNT/data"
	cat > "$MNT/cgscan.env" <<-'T'
		# Settings for the scanner on the live stick, same names as in the repo's .env.
		# CGSCAN_MB_KEY=...          MalwareBazaar key; needs the network started first
	T
	chmod 600 "$MNT/cgscan.env"
	chown -R 1000:1000 "$MNT/cases" "$MNT/data" "$MNT/cgscan.env"    # the live user
	close_cases
	sync "$DEV"
	echo "== done. Next: live/make-stick.sh data $DEV FILE... to add allowlists and rules"
	;;

data)
	[ $# -ge 2 ] || usage
	for f in "${@:2}"; do
		[ -f "$f" ] || die "$f isn't a file"
		case "$f" in *.bloom|*.yarc) ;; *) die "$f: only .bloom and .yarc files" ;; esac
	done
	check_disk "$1"
	CASES=$(part CGSCAN_CASES)
	[ -b "$CASES" ] || die "no case partition on $DEV"
	open_cases "$CASES"
	mount_cases
	for f in "${@:2}"; do
		name=$(basename "$f")
		case "$f" in *.yarc) name=rules.yarc ;; esac
		echo "== $f -> data/$name"
		cp "$f" "$MNT/data/$name.new"
		sync "$MNT/data/$name.new"
		cmp "$f" "$MNT/data/$name.new"
		mv "$MNT/data/$name.new" "$MNT/data/$name"
		chown 1000:1000 "$MNT/data/$name"
		if [ "$name" = rules.yarc ] && ! grep -q '^CGSCAN_YARA_COMPILED=' "$MNT/cgscan.env"; then
			echo "CGSCAN_YARA_COMPILED=/cases/data/rules.yarc" >> "$MNT/cgscan.env"
		fi
	done
	df -h --output=avail,size "$MNT"
	close_cases
	echo "== done"
	;;

verify)
	# Windows on an infected PC could write to the stick while it's plugged in.
	[ $# = 2 ] || usage
	IMG=$(realpath -e "$1") || die "$1 doesn't exist"
	check_disk "$2"
	blockdev --flushbufs "$DEV"
	read -r START SIZE < <(sfdisk -J "$IMG" | python3 -c '
import json, sys
p = json.load(sys.stdin)["partitiontable"]["partitions"]
print(p[0]["start"], p[-1]["start"] + p[-1]["size"] - p[0]["start"])')
	# The partition table in between differs: it has one more partition.
	if cmp -n 440 "$IMG" "$DEV" && cmp -i $((START * 512)) -n $((SIZE * 512)) "$IMG" "$DEV"; then
		echo "the system on $DEV is exactly $(basename "$IMG")"
	else
		echo "THE SYSTEM ON $DEV HAS CHANGED. Don't boot it; write it again." >&2
		exit 1
	fi
	;;

*) usage ;;
esac
