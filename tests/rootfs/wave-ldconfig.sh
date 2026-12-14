#!/bin/sh
# Disposable Linux guest only, reference glibc on RAM filesystems.
set -eu
[ -x /rb/ldconfig ] && grep -q 'rdinit=/init' /proc/cmdline || exit 1
/sbin/ldconfig /lib64
/rb/ldconfig -p | grep -F '=> /lib64/libc.so.6'
mkdir /etc/ld.so.conf.d /testlibs
echo 'include /etc/ld.so.conf.d/*.conf' >/etc/ld.so.conf
echo '/testlibs' >/etc/ld.so.conf.d/test.conf
mv /lib64/libc.so.6 /testlibs/libc.so.6.10
cp /testlibs/libc.so.6.10 /testlibs/libc.so.6.9
/rb/ldconfig -v
test "$(readlink /testlibs/libc.so.6)" = libc.so.6.10
/sbin/ldconfig -p | grep -F '=> /testlibs/libc.so.6'
/rb/ldconfig -p | grep -F '=> /testlibs/libc.so.6'
# Only the new cache can resolve libc in this nonstandard directory.
/usr/local/bin/addr2line --version | grep 'GNU addr2line'
cp /etc/ld.so.cache /tmp/before
rm /testlibs/libc.so.6
/rb/ldconfig -n /testlibs
test "$(readlink /testlibs/libc.so.6)" = libc.so.6.10
cmp /tmp/before /etc/ld.so.cache
rm /testlibs/libc.so.6
/rb/ldconfig -X -C /tmp/alternate
test ! -e /testlibs/libc.so.6
/sbin/ldconfig -p -C /tmp/alternate | grep -F '=> /testlibs/libc.so.6.10'
echo keep >/testlibs/libc.so.6
if /rb/ldconfig; then exit 1; fi
test "$(cat /testlibs/libc.so.6)" = keep
cmp /tmp/before /etc/ld.so.cache
rm /testlibs/libc.so.6
/rb/ldconfig
head -c 51 /etc/ld.so.cache >/tmp/bad
if /rb/ldconfig -p -C /tmp/bad; then exit 1; fi
if /rb/ldconfig -C /tmp/bad; then exit 1; fi
test "$(wc -c </tmp/bad)" = 51
ln -s /tmp/before /tmp/link
if /rb/ldconfig -C /tmp/link; then exit 1; fi
cmp /tmp/before /etc/ld.so.cache
echo LDCONFIG_PASS
