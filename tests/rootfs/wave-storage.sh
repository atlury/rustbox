#!/bin/sh
# Disposable QEMU initramfs only. Never operate on a caller-provided disk.
(
set -eu
[ -x /rb/fallocate ] && [ -x /bin/busybox ] || exit 1
B=/rb
work=$(mktemp -d /tmp/storage.XXXXXX)
cd "$work"
$B/fallocate -l 8M blank
[ "$(stat -c %s blank)" = 8388608 ]
cp blank original
$B/fallocate -k -o 8M -l 4K blank
[ "$(stat -c %s blank)" = 8388608 ]
printf x | dd of=blank conv=notrunc 2>/dev/null
$B/fallocate -p -l 4096 blank
cmp blank original
ln -s blank alias
if $B/fallocate -o 1M -l 8M alias; then exit 1; fi
if $B/fallocate -l 0 bad; then exit 1; fi
[ ! -e bad ]
if $B/blkdiscard blank; then exit 1; fi
if $B/blockdev --getss blank; then exit 1; fi
cat >gpt <<'GPT'
label: gpt
label-id: 89012345-6789-4123-8345-678912345678
start=2048,size=2048,type=L,uuid=98765432-1234-4def-8abc-123456abcdef,name="test root"
start=4096,size=4096,type=S
GPT
$B/sfdisk -nq blank <gpt
cmp blank original
if sed 's/start=4096/start=4095/' gpt | $B/sfdisk blank; then exit 1; fi
cmp blank original
$B/sfdisk -q blank <gpt
$B/sfdisk -d blank >dump
grep 'name="test root"' dump
grep 'label-id: 89012345-6789-4123-8345-678912345678' dump
$B/partx -rg -o NR,START,END,SECTORS blank >actual
printf '1 2048 4095 2048\n2 4096 8191 4096\n' | cmp - actual
cp blank before
if $B/sfdisk -q blank <gpt; then exit 1; fi
cmp blank before
printf 'g\nn\n\n2048\n+1M\nw\n' | $B/fdisk original
[ "$($B/partx -sgb -o SIZE original)" = 1048576 ]
printf 'x' | dd of=original bs=1 seek=8388100 conv=notrunc 2>/dev/null
if $B/fdisk -l original; then exit 1; fi
echo STORAGE_IMAGES_PASS
if [ -f /ext.img ]; then
    cp /ext.img ext
elif /bin/busybox --list | grep -qx mkfs.ext2; then
    $B/fallocate -l 4M ext
    /bin/busybox mkfs.ext2 -F -L wave-label ext
fi
if [ -e ext ]; then
    [ "$($B/e2label ext)" = wave-label ]
    $B/dumpe2fs -h ext | grep '^Filesystem volume name: wave-label$'
    cp ext ext-orig
    if $B/e2label ext 12345678901234567; then exit 1; fi
    ln -s ext ext-ref
    if $B/e2label ext-ref bad; then exit 1; fi
    ln ext shared
    if $B/e2label ext bad; then exit 1; fi
    rm shared
    cmp ext ext-orig
    $B/e2label ext 0123456789ABCDEF
    [ "$($B/e2label ext)" = 0123456789ABCDEF ]
    $B/e2label ext ''
    [ -z "$($B/e2label ext)" ]
    $B/e2label ext wave-label
    cmp ext ext-orig
    echo STORAGE_EXT_PASS
else
    echo STORAGE_EXT_SKIP
fi
if [ -e /loop.ko ] && [ ! -e /dev/loop-control ]; then /bin/busybox insmod /loop.ko; fi
if [ -e /dev/loop-control ]; then
    if [ -e ext ]; then
        busy=$($B/losetup -rf --show "$work/ext")
        if [ -f /ext4.ko ]; then
            for m in crc32c_generic crc16 mbcache jbd2 ext4; do insmod "/$m.ko"; done
            mkdir mounted
            mount -t ext4 -o ro "$busy" mounted
        fi
        if $B/e2label ext bad; then exit 1; fi
        if $B/e2label "$busy" bad; then exit 1; fi
        cmp ext ext-orig
        if [ -d mounted ]; then
            umount mounted
            cp ext writable
            rw=$($B/losetup -f --show "$work/writable")
            $B/mount -t ext4 "$rw" mounted
            echo original >mounted/before
            $B/fsfreeze -f mounted
            (echo started >ready; echo resumed >mounted/after) &
            writer=$!
            while [ ! -e ready ]; do sleep .01; done
            sleep .1
            kill -0 "$writer"
            [ ! -e mounted/after ]
            $B/fsfreeze -u mounted
            wait "$writer"
            [ "$(cat mounted/after)" = resumed ]
            $B/fstrim -v -m 4096 mounted >trim
            awk 'END {exit !(NR == 1 && $2 > 0 && $2 < 4194304)}' trim
            [ "$(cat mounted/before)" = original ]
            $B/umount mounted
            $B/losetup -d "$rw"
            echo STORAGE_THAW_PASS
            for m in ext4 jbd2 mbcache crc16 crc32c_generic; do rmmod "$m"; done
        fi
        $B/losetup -d "$busy"
    fi
    $B/fallocate -l 2M backing
    $B/mkswap -q -L wave-swap backing
    dev=$($B/losetup -f --show "$work/backing")
    case "$dev" in /dev/loop[0-9]*) ;; *) exit 1;; esac
    [ "$($B/blockdev --getsize64 "$dev")" = 2097152 ]
    [ "$($B/findfs LABEL=wave-swap)" = "$dev" ]
    $B/swapon -p 17 "$dev"
    $B/swapon -s | cmp - /proc/swaps
    awk -v dev="$dev" '$1==dev && $5==17 {found=1} END {exit !found}' /proc/swaps
    $B/swapoff "$dev"
    [ "$(wc -l </proc/swaps)" = 1 ]
    echo STORAGE_SWAP_PASS
    if $B/blkdiscard -o 1 -l 512 "$dev"; then exit 1; fi
    $B/blkdiscard -o 0 -l 4096 "$dev"
    dd if="$dev" bs=4096 count=1 2>/dev/null >actual
    dd if=/dev/zero bs=4096 count=1 2>/dev/null | cmp - actual
    node=${dev##*/}
    $B/iostat -dk >io
    awk -v name="$node" '$1==name {print $5, $6}' io >observed
    awk '{print int($3/2), int($7/2)}' "/sys/class/block/$node/stat" | cmp - observed
    echo IOSTAT_DISK_PASS
    $B/losetup -d "$dev"
    echo STORAGE_LOOP_PASS
else
    echo STORAGE_LOOP_SKIP
fi
if [ -e /zram.ko ] && [ ! -e /sys/module/zram ]; then
    if [ -e /lz4_compress.ko ] && [ ! -e /sys/module/lz4_compress ]; then /bin/busybox insmod /lz4_compress.ko; fi
    /bin/busybox insmod /zram.ko num_devices=1
    z=$($B/zramctl -f)
    $B/zramctl -s 8M "$z"
    [ "$($B/zramctl -bn "$z")" = "$z 8388608" ]
    $B/zramctl -r "$z"
    [ "$($B/zramctl -bn "$z")" = "$z 0" ]
    echo STORAGE_ZRAM_PASS
else
    echo STORAGE_ZRAM_SKIP
fi
cd /
rm -rf "$work"
echo STORAGE_PASS
)
