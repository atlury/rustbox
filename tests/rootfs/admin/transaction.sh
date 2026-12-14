#!/bin/sh
# In a diskless VM only. The native root image lives in /profile.
set -eu
[ "$$" = 1 ] && [ -x /profile/usr/bin/rust-init ] || exit 1
export PATH=/bin:/usr/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mkdir -p /profile/dev
mount -t devtmpfs devtmpfs /profile/dev
exec </dev/null >/dev/console 2>&1
trap 'echo WAVE_FAIL; sleep 10' EXIT
pkg() { /usr/bin/zpk --root /profile --no-network --no-scripts --force-non-repository "$@"; }
core(){
    find /profile/usr/bin /profile/sbin /profile/bin -type f -exec sha256sum {} + |sort
    find /profile/usr/bin /profile/sbin /profile/bin -type l -exec ls -ld {} + |awk '{print $(NF-2), $NF}' |sort
}
core >/tmp/before
pkg add --initdb
mkdir -p /profile/etc/apk/keys
cp /packages/rustbox-test.rsa.pub /profile/etc/apk/keys/
file=/packages/rb-tools-1.0-r0.apk
pkg verify "$file"
pkg add "$file"
for path in /usr/bin/getent /bin/login /usr/bin/mke2fs /usr/bin/ip-full /usr/sbin/setfont /sbin/wpa_supplicant /usr/bin/openssh; do
    pkg info -W "$path" |grep rb-tools-1.0-r0
    test -x "/profile$path"
done
test "$(readlink /profile/usr/bin/ssh)" = rustbox-primitives
test "$(readlink /profile/usr/bin/ip)" = rustbox-primitives
test "$(readlink /profile/usr/bin/mkfs.ext4)" = mke2fs
printf '%s\n' 'root:x:0:0:root:/root:/bin/sh' 'admin:x:420:420::/:/bin/sh' >/profile/etc/passwd
chroot /profile /usr/bin/getent passwd 420 |grep '^admin:'
chroot /profile /usr/bin/ip-full -Version
chroot /profile /usr/bin/openssh -V
umount /profile/dev
pkg del rb-tools
test ! -e /profile/usr/bin/getent
core >/tmp/after
cmp /tmp/before /tmp/after
echo ZPK_TOOLS_PASS
echo WAVE_PASS
trap - EXIT
sleep 10
