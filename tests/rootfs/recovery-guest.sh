#!/bin/sh
# Only PID 1 in the recovery-guest.py RAM-only guest.
set -eu
[ "$$" = 1 ] && [ -x /usr/bin/e2fsck ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/usr/bin:/bin LC_ALL=C
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw rb_recovery_test=1 /proc/cmdline || exit 1
mount -t devtmpfs devtmpfs /dev
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
exec </dev/null >/dev/console 2>&1
trap 'echo RECOVERY_FAIL; sleep 10' EXIT
cd /tmp
: >/etc/fstab
ln -s /proc/mounts /etc/mtab
for kind in ext2 ext3 ext4; do
    file=/tmp/$kind
    truncate -s 24M "$file"
    if [ "$kind" = ext4 ]; then
        /usr/bin/mke2fs -Fq -t ext4 -b 1024 "$file"
    else
        "/usr/bin/mkfs.$kind" -Fq -b 1024 "$file"
    fi
    tune2fs -L "$kind-test" "$file"
    tune2fs -l "$file" | grep "^Filesystem volume name: *$kind-test$"
    /usr/bin/fsck -V -t "$kind" -fn "$file"
    /usr/bin/e2fsck -fn "$file"
    resize2fs "$file" 16M
    [ "$(stat -c %s "$file")" = 16777216 ]
    tune2fs -l "$file" | grep '^Block count: *16384$'
    "/usr/bin/fsck.$kind" -fn "$file"
    resize2fs "$file" 32M
    [ "$(stat -c %s "$file")" = 33554432 ]
    tune2fs -l "$file" | grep '^Block count: *32768$'
    /usr/bin/e2fsck -fn "$file"
done
echo EXT_RECOVERY_PASS
# Group 0's descriptor names the block bitmap. Mark occupied metadata blocks free.
bitmap=$(dd if=ext2 bs=1 skip=2048 count=4 2>/dev/null | od -An -tu4 | tr -d ' ')
[ "$bitmap" -gt 2 ] && [ "$bitmap" -lt 8192 ] || exit 1
printf '\000' | dd of=ext2 bs=1 seek=$((bitmap * 1024)) conv=notrunc 2>/dev/null
cp ext2 before
rc=0
/usr/bin/fsck -t ext2 -fn /tmp/ext2 || rc=$?
echo "fsck -n returned $rc"
[ "$rc" = 4 ]
cmp before ext2
rc=0
/usr/bin/e2fsck -fy ext2 || rc=$?
echo "e2fsck -y returned $rc"
[ "$rc" = 1 ]
/usr/bin/fsck -t ext2 -fn /tmp/ext2
echo EXT_REPAIR_PASS
if [ -x /usr/bin/partprobe ]; then
    truncate -s 8M dos
    printf '\000\000\000\000\203\000\000\000\000\010\000\000\000\010\000\000' | dd of=dos bs=1 seek=446 conv=notrunc 2>/dev/null
    printf '\125\252' | dd of=dos bs=1 seek=510 conv=notrunc 2>/dev/null
    cp dos snapshot
    partprobe -d -s /tmp/dos >report
    grep '^/tmp/dos: msdos partitions 1$' report
    cmp snapshot dos
    echo PARTPROBE_PASS
fi
trap - EXIT
sleep 10
