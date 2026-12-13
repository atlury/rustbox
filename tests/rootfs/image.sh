#!/usr/bin/env bash
# Run inside the Linux build guest. All generated files stay in a fresh directory.
set -euo pipefail
arch=${1:?architecture}
root=$(realpath "${2:?staged root with zpk}")
probe=$(realpath "${3:?native pkgconf-boot driver}")
module=$(realpath "${4:?matching kernel module or installed modules directory}")
fixtures=$(realpath "${5:?fixture directory}")
out=${6:?new work directory}
test -x "$root/usr/bin/zpk"
[[ -d $module || -s $module ]]
mkdir "$out"
cd "$out"
"$probe" "$arch" - - - "$probe" boot stage
cp -a "$root"/{usr,init,sbin} boot/root/
cp -a "$root/etc/apk" boot/root/etc/
cp -R "$fixtures" boot/root/packages
touch boot/root/expect-zpk boot/root/expect-mounts
cat >boot/root/etc/fstab <<'EOF'
tmpfs /mnt/boot\040volume tmpfs size=2m,mode=750,user,nouser,exec,noexec,ro,rw 0 0
tmpfs /mnt/off tmpfs noauto 0 0
EOF
tree=boot/root/lib/modules/6.12.0
mkdir -p "$tree"
if [[ -d $module ]]; then
    # Preserve installed paths and indexes. Exclude the Kbuild host symlink.
    test -s "$module/modules.dep"
    cp -a "$module"/{kernel,modules.*} "$tree/"
    test -s "$tree/kernel/drivers/block/brd.ko"
    echo brd >boot/root/etc/modules
    if [[ -f $tree/kernel/fs/fat/vfat.ko ]]; then
        printf '%s\n' vfat msdos dummy >>boot/root/etc/modules
        touch boot/root/expect-modules
    fi
    echo /lib/modules/6.12.0/kernel/drivers/block/brd.ko >boot/root/module-test
else
    cp "$module" "$tree/"
    echo "/lib/modules/6.12.0/${module##*/}" >boot/root/module-test
fi
if [[ ${RUSTBOX_TEST_NETWORK:-0} == 1 ]]; then
    touch boot/root/expect-network
    echo 'nameserver 127.0.0.1' >boot/root/etc/resolv.conf
fi
if [[ ${RUSTBOX_TEST_NAMESPACES:-0} == 1 ]]; then
    touch boot/root/expect-namespaces
fi
if [[ ${RUSTBOX_TEST_VOLUME:-0} == 1 ]]; then
    if [[ -f ../loop.ext4.gz ]]; then
        gzip -dc ../loop.ext4.gz >boot/root/volume.ext4
    else
        truncate -s 16M boot/root/volume.ext4
        mke2fs -q -t ext4 -F -b 4096 boot/root/volume.ext4
    fi
fi
"$root/usr/bin/mkinitramfs" --console -o root.gz boot/root
"$root/usr/bin/lsinitramfs" root.gz >entries
for entry in init dev/console usr/bin/probe sbin/depmod usr/bin/zpk expect-zpk expect-mounts etc/fstab;do
    grep -Fxq "$entry" entries
done
