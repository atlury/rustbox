#!/bin/sh
# Synthetic efivarfs records in a private RAM directory, no firmware access.
(
set -eu
[ -x /rb/efibootmgr ] && grep -q 'rdinit=/init' /proc/cmdline || exit 1
work=$(mktemp -d /tmp/efitest.XXXXXX)
cd "$work"
mkdir -m 700 vars
guid=8be4df61-93ca-11d2-aa0d-00e098032b8c
order=vars/BootOrder-$guid
next=vars/BootNext-$guid
one=vars/Boot0001-$guid
mgr() { /rb/efibootmgr --efivarfs vars "$@"; }
reject() { if mgr "$@"; then echo "accepted invalid arguments $*"; exit 1; fi; }
# Active load option, UTF-16 description, one PCI device path node, EndEntire.
printf '\007\000\000\000\001\000\000\000\012\000R\000B\000\000\000\001\001\006\000\000\001\177\377\004\000' >original
cp original "$one"
cp original vars/Boot000A-$guid
ln -s vars alias
if /rb/efibootmgr --efivarfs alias -n 1; then exit 1; fi
[ ! -e "$next" ]
if /rb/efivar --efivarfs vars -w -n "$guid-BootOrder"; then exit 1; fi
[ ! -e "$order" ]
mgr --bootorder 000a,1
mgr --bootnext=0001
printf '\007\000\000\000\012\000\001\000' >expected
printf '\007\000\000\000\001\000' >want
cmp expected "$order"
cmp want "$next"
mgr | grep '^BootOrder: 000A,0001$'
/rb/efivar --efivarfs vars -p -n "$guid-BootNext" | grep '01 00$'
inode=$(stat -c %i "$next")
mgr -n1
[ "$inode" = "$(stat -c %i "$next")" ]
reject --bootorder ""
reject -o 1,0001
reject -o 1,2
reject -o 1,
reject --bootord 1
reject -n 1,000A
reject -n 10001
reject -n +1
reject -n 1 -O
reject -N -N
reject -o 1 -n 1
reject -n 1 --efivarfs vars
cp original vars/Boot0002-$guid
printf '\000' | dd of=vars/Boot0002-$guid bs=1 seek=4 conv=notrunc 2>/dev/null
reject -n 2
cp original vars/Boot0002-$guid
printf '\001' | dd of=vars/Boot0002-$guid bs=1 seek=23 conv=notrunc 2>/dev/null
reject -o 1,2
rm vars/Boot0002-$guid
cmp want "$next"
cmp expected "$order"
mgr -o 1
cmp want "$order"
mgr -na
printf '\007\000\000\000\012\000' | cmp - "$next"
mgr --delete-bootnext
mgr --delete-bootorder
[ ! -e "$next" ] && [ ! -e "$order" ] || exit 1
reject -N
ln -s ../want "$next"
reject -N
reject -n 1
[ -L "$next" ]
rm "$next"
ln want "$order"
reject -o 1
reject -O
cmp want "$order"
rm "$order"
printf '\006\000\000\000\012\000' >"$order"
reject -O
reject -o 1
printf '\006\000\000\000\012\000' | cmp - "$order"
rm "$order"
mgr -n1
mgr -o1,a
mgr -N
mgr -O
chmod 0777 vars
reject -n 1
chmod 0700 vars
cmp "$one" original
cmp vars/Boot000A-$guid original
[ "$(ls -A vars | wc -l)" -eq 2 ]
cd /
rm -r "$work"
echo EFI_SELECT_PASS
)
