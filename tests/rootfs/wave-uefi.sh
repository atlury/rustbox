#!/bin/sh
# Only PID 1 in wave-uefi.py, with an ephemeral EDK2 variable store.
set -eu
[ "$$" = 1 ] && [ -x /rb/efibootmgr ] && [ -f /efivarfs.ko ] || exit 1
export PATH=/bin:/usr/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw rb_disposable_edk2=1 /proc/cmdline || exit 1
mount -t devtmpfs devtmpfs /dev
mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
trap 'echo EFI_PFLASH_FAIL; sleep 10' EXIT
insmod /efivarfs.ko
vars=/sys/firmware/efi/efivars
mount -t efivarfs efivarfs "$vars"
guid=8be4df61-93ca-11d2-aa0d-00e098032b8c
next=$vars/BootNext-$guid
order=$vars/BootOrder-$guid
mgr=/rb/efibootmgr
$mgr -v >/tmp/initial
cat /tmp/initial
grep -Fq 'Boot0001* EFI Internal Shell' /tmp/initial
if grep -qw rb_check_saved=1 /proc/cmdline; then
    grep -q '^BootOrder: 0001,0000$' /tmp/initial
    [ ! -e "$next" ]
    echo EFI_SAVED_PASS
    trap - EXIT
    sleep 10
    exit 0
fi
grep -q '^BootOrder: 0000,0001$' /tmp/initial
[ ! -e "$next" ]
cp "$order" /tmp/original
cp "$vars/Boot0001-$guid" /tmp/entry
printf '\007\000\000\000\001\000' >/tmp/expected
if $mgr -n FFFF; then exit 1; fi
if $mgr -n 0000; then exit 1; fi
if $mgr -o 1,0001; then exit 1; fi
if $mgr --efivarfs "$vars" -n 0001; then exit 1; fi
cmp "$order" /tmp/original
[ ! -e "$next" ]
$mgr -n 0001
$mgr -o 0001
remount() {
    umount "$vars"
    mount -t efivarfs efivarfs "$vars"
}
remount
cmp "$next" /tmp/expected
cmp "$order" /tmp/expected
$mgr | grep '^BootNext: 0001$'
/rb/efivar -p -n "$guid-BootOrder" | grep '01 00$'
$mgr -N
$mgr -O
remount
[ ! -e "$next" ] && [ ! -e "$order" ] || exit 1
$mgr --bootorder=0001
remount
cmp "$order" /tmp/expected
cmp "$vars/Boot0001-$guid" /tmp/entry
sync
echo EFI_PFLASH_PASS
trap - EXIT
sleep 10
