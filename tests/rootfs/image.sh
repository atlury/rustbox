#!/usr/bin/env bash
# Run inside the Linux build guest. All generated files stay in a fresh directory.
set -euo pipefail
arch=${1:?architecture}
root=$(realpath "${2:?staged root with zpk}")
probe=$(realpath "${3:?native pkgconf-boot driver}")
module=$(realpath "${4:?matching kernel module}")
fixtures=$(realpath "${5:?fixture directory}")
out=${6:?new work directory}
test -x "$root/usr/bin/zpk"
test -s "$module"
mkdir "$out"
cd "$out"
"$probe" "$arch" - - - "$probe" boot stage
cp -a "$root"/{usr,init,sbin} boot/root/
cp -R "$fixtures" boot/root/packages
touch boot/root/expect-zpk
mkdir -p boot/root/lib/modules/6.12.0
cp "$module" boot/root/lib/modules/6.12.0/
echo "/lib/modules/6.12.0/${module##*/}" >boot/root/module-test
"$root/usr/bin/mkinitramfs" --console -o root.gz boot/root
"$root/usr/bin/lsinitramfs" root.gz >entries
for entry in init dev/console usr/bin/probe sbin/depmod usr/bin/zpk expect-zpk;do
    grep -Fxq "$entry" entries
done
