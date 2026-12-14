#!/bin/sh
set -eu
[ "$$" = 1 ] && [ -x /rb/rustbox-primitives ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/bin:/usr/bin:/usr/sbin:/sbin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp
exec </dev/null >/dev/console 2>&1
trap 'echo WAVE_FAIL; sleep 10' EXIT
umask 022
chmod 755 /
echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
/rb/ip link set lo up
for t in services console extra-console process efi admin hardware mdev storage gpgv nft links; do
    echo "test $t"
    sh "/wave-$t.sh"
done
sh /wave-jobs.sh
sh /wave-ldconfig.sh
/usr/local/bin/addr2line -f -e /usr/local/bin/addr2line 0 >/tmp/sym
grep -F '??' /tmp/sym
/rb/nm /wave-clock >/tmp/names
addr=$(awk '/wave_clock4main/ {print $1;exit}' /tmp/names)
test -n "$addr"
for mode in -f -afsp; do
    /usr/local/bin/addr2line "$mode" -e /wave-clock "0x$addr" 0 >/tmp/gnu
    grep 'wave-clock.rs:' /tmp/gnu
    /rb/addr2line "$mode" -e /wave-clock "0x$addr" 0 >/tmp/rust
    cmp /tmp/gnu /tmp/rust || { cat /tmp/rust; exit 1; }
    /rb/addr2line "$mode" -e /packed-clock "0x$addr" 0 >/tmp/packed
    cmp /tmp/gnu /tmp/packed
done
/usr/local/bin/addr2line -afsp -j .text -e /wave-clock 0 1 >/tmp/gnu
/rb/addr2line -afsp -j .text -e /packed-clock 0 1 >/tmp/packed
cmp /tmp/gnu /tmp/packed || { cat /tmp/gnu /tmp/packed; exit 1; }
echo TOOLCHAIN_PASS
printf '*/5 * * * * echo schedule\n' >/tmp/cron
/rb/crontab /tmp/cron
if printf '63 * * * * bad\n' | /rb/crontab -; then exit 1; fi
/rb/crontab -l | cmp - /tmp/cron
/rb/crontab -r
if /rb/crontab -l; then exit 1; fi
echo CRONTAB_PASS
/rb/hwclock -r
/rb/hwclock -s
/rb/hwclock -w
echo RTC_PASS
mkdir /a /b /next
/rb/mount -t tmpfs tmpfs /a
echo moved >/a/test
/rb/mount --move /a /b
[ ! -e /a/test ] && [ "$(cat /b/test)" = moved ] || exit 1
if /rb/mount --move /a /b; then exit 1; fi
/rb/umount /b
if /rb/switch_root /next /init; then exit 1; fi
for m in crc32c_generic crc16 mbcache jbd2 ext4; do insmod "/$m.ko"; done
/rb/mount -t ext4 -o ro,loop /ext.img /a || { dmesg | tail; exit 1; }
test -d /a/lost+found
/rb/umount /a
echo MOUNT_PASS
/rb/mount -t tmpfs tmpfs /next
insmod /squashfs.ko
insmod /overlay.ko
cp -a /base.sqfs /bin /lib /rb /next/
mkdir /next/etc
cat >/next/init <<'END'
#!/bin/sh
set -eu
trap 'echo WAVE_FAIL; sleep 10' EXIT
[ "$$" = 1 ] && [ ! -e /ext.img ] && [ -d /proc/1 ] && [ -c /dev/null ] || exit 1
echo SWITCH_ROOT_PASS
mkdir /new
/rb/mount -t tmpfs tmpfs /new
mkdir /new/old
cp -a /base.sqfs /bin /lib /new/
rm /new/bin/mount
cp /rb/rustbox-primitives /new/bin/mount
cp /rb/rust-init /new/init
/rb/pivot_root /new /new/old
cd /
[ -d /old/proc/1 ]
echo PIVOT_ROOT_PASS
mkdir -p /etc /proc /sys /dev /tmp /run /var/log /sbin
exec /init
END
chmod 755 /next/init
exec /rb/switch_root /next /init
