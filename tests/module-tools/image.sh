#!/usr/bin/env bash
# Assemble a Linux 6.12.0 guest fixture. Module loading happens only in QEMU.
set -euo pipefail
stage=$(realpath "${1:?staged root}")
probe=$(realpath "${2:?Linux guest driver}")
ko=$(realpath "${3:?matching uncompressed test module}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$probe" "$(uname -m)" - - - "$probe" "$work/boot" stage
root=$work/boot/root
cp -a "$stage"/{init,sbin,usr} "$root/"
mkdir -p "$root/lib/modules/6.12.0"
cp "$ko" "$root/lib/modules/6.12.0/"
echo "/lib/modules/6.12.0/$(basename "$ko")" >"$root/module-test"
basename "$ko" .ko >"$root/etc/modules"
"$stage/usr/bin/mkinitramfs" --console -o "$work/image.gz" "$root"
"$stage/usr/bin/lsinitramfs" "$work/image.gz" | grep -x dev/console >&2
cat "$work/image.gz"
