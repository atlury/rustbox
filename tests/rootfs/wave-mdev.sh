#!/bin/sh
# Disposable Linux guest. Place all created nodes in a private tmpfs, never
# the guest's actual /dev. Expose only kernel inputs and the staged program.
(
set -eu
[ -x /rb/mdev ] || exit 1
root=$(mktemp -d /tmp/mdev.XXXXXX)
mkdir "$root/dev" "$root/proc" "$root/sys"
mount -o bind /sys "$root/sys"
mount -o bind /proc "$root/proc"
mount -t tmpfs -o mode=0755 tmpfs "$root/dev"
cp /rb/rustbox-primitives "$root/mdev"
if [ -e /loop.ko ] && [ ! -e /sys/module/loop ]; then
    insmod /loop.ko max_loop=2
    loaded=yes
fi
chroot "$root" /mdev -s
[ -c "$root/dev/null" ]
[ "$(stat -c %t:%T "$root/dev/null")" = 1:3 ]
inode=$(stat -c %i "$root/dev/null")
chroot "$root" /mdev -s
[ "$(stat -c %i "$root/dev/null")" = "$inode" ]
rm "$root/dev/null"
event() {
    ACTION="$1" DEVNAME="$2" MAJOR=1 MINOR=3 SUBSYSTEM=mem DEVPATH=/devices/virtual/mem/null chroot "$root" /mdev
}
if event add ../bad; then exit 1; fi
if event add random; then exit 1; fi
event add null
[ -c "$root/dev/null" ]
if event remove null; then exit 1; fi
[ -c "$root/dev/null" ]
if [ "${loaded:-}" = yes ]; then
    [ -b "$root/dev/loop0" ]
    rmmod loop
    ACTION=remove DEVNAME=loop0 MAJOR=7 MINOR=0 SUBSYSTEM=block DEVPATH=/devices/virtual/block/loop0 chroot "$root" /mdev
    [ ! -e "$root/dev/loop0" ]
    echo MDEV_REMOVE_PASS
fi
umount "$root/dev"
umount "$root/proc"
umount "$root/sys"
rm "$root/mdev"
rmdir "$root/dev" "$root/proc" "$root/sys" "$root"
echo MDEV_PASS
)
