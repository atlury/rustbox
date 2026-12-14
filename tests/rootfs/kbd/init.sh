#!/bin/sh
set -eu
[ "$$" = 1 ] && [ -x /rb/rustbox-primitives ] && [ -f /gpu ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/rb:/usr/bin:/usr/sbin:/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw kbd_guest=1 /proc/cmdline
mount -t devtmpfs devtmpfs /dev
mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
trap 'echo KBD_FAIL; sleep 10' EXIT
set -x
for m in $(cat /gpu); do insmod "/$m.ko"; done
grep -q virtio_gpudrmfb /proc/fb
vt=/dev/tty1
test -c "$vt"
exec 9<>"$vt"
[ "$(fgconsole)" = 1 ]
chvt 2
[ "$(fgconsole)" = 2 ]
chvt 1
[ "$(fgconsole)" = 1 ]
deallocvt 2
openvt -c 3 -w -- /bin/sh -c '/rb/tty >/tmp/which-vt'
[ "$(cat /tmp/which-vt)" = /dev/tty3 ]
deallocvt 3
setmetamode metabit <"$vt"
kbdinfo -C "$vt" gkbmeta metabit
setmetamode escprefix <"$vt"
kbdinfo -C "$vt" gkbmeta escprefix
setleds -F +caps <"$vt"
kbdinfo -C "$vt" gkbled capslock
setleds -F -caps <"$vt"
kbdinfo -C "$vt" getmode text
/bin/kbd_mode -C "$vt" -a
kbdinfo -C "$vt" gkbmode xlate
/bin/kbd_mode -C "$vt" -u
kbdinfo -C "$vt" gkbmode unicode
for map in us de us; do
    loadkeys -C "$vt" -u "/usr/share/keymaps/xkb/$map.map.gz"
    dumpkeys -C "$vt" -k > /tmp/keys
    case $map in us) letter=y ;; de) letter=z ;; esac
    grep -Eq "^keycode +21 = [ +]*$letter +" /tmp/keys
done
cd /tmp
gzip -dc /usr/share/consolefonts/lat9w-16.psfu.gz >original.psf
psfgettable original.psf original.uni
psfstriptable original.psf bare.psf
psfaddtable bare.psf original.uni rebuilt.psf
psfxtable -i rebuilt.psf -ot rebuilt.uni
cmp original.psf rebuilt.psf
setfont -C "$vt" /usr/share/consolefonts/lat9w-16.psfu.gz
setfont -C "$vt" -O saved.psf /usr/share/consolefonts/default8x16.psfu.gz
psfstriptable saved.psf saved-bare.psf
# The kernel can return PSF1 even when the supplied font is PSF2.
# Both hold exactly 256 glyphs of 16 bytes after their respective headers.
[ "$(wc -c <bare.psf)" = 4128 ]
case $(wc -c <saved-bare.psf) in 4100|4128) ;; *) exit 1 ;; esac
tail -c 4096 bare.psf >glyphs
tail -c 4096 saved-bare.psf | cmp - glyphs
showconsolefont -C "$vt" -i >dims 2>&1
grep -Fx 8x16x256 dims
[ "$(/rb/tty <"$vt")" = "$vt" ]
/rb/stty -F "$vt" sane
sane=$(/rb/stty -F "$vt" -g)
/rb/stty -F "$vt" -echo
[ "$(/rb/stty -F "$vt" -g)" != "$sane" ]
/rb/reset <"$vt" >reset
[ "$(/rb/stty -F "$vt" -g)" = "$sane" ]
printf '\033c' | cmp - reset
/rb/clear >screen
printf '\033[H\033[2J\033[3J' | cmp - screen
echo KBD_PASS
sleep 10
