# Shown once, on the first console.
if [ "$(id -un)" = cgscan ] && [ ! -e /run/cgscan-greeted ] && [ -t 0 ]; then
	sudo touch /run/cgscan-greeted
	cat <<'T'

  cybergrind-scanner live. Nothing on this PC has been mounted.

    sudo cgscan volumes              find the Windows partition
    sudo cgscan volumes mount        mount it read-only at /mnt/win
    cgscan /mnt/win --windows --autoruns-only --case ~/cases/NAME
    sudo poweroff                    when you're done

T
	echo "  Unlocking the case partition (Ctrl+C to skip; sudo cgscan-unlock later)."
	sudo cgscan-unlock || true
fi
