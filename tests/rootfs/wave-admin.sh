#!/bin/sh
# Disposable guest only. Hardware data comes from synthetic tables and a
# private mock sysfs. No device files are opened.
(
set -eu
[ -x /rb/rustbox-primitives ] && [ -d /proc/1 ] || exit 1
mkdir /tmp/admin-test
cd /tmp/admin-test
/rb/mcookie >a
/rb/mcookie >b
grep -Eq '^[0-9a-f]{32}$' a
grep -Eq '^[0-9a-f]{32}$' b
if cmp -s a b; then exit 1; fi
rm a b
/rb/capsh --decode=3 | grep -q '=cap_chown,cap_dac_override$'
/rb/capsh --print | grep -q '^CapBnd:'
/rb/capsh --drop=all -- -c 'cat /proc/self/status' >dropped
[ "$(grep -cE '^Cap(Inh|Prm|Eff|Bnd|Amb):[[:space:]]+0+$' dropped)" = 5 ]
/rb/keyctl capabilities | grep -Eq '^([0-9a-f]{2})+$'
/rb/keyctl quota | grep -q '^0:'
if /rb/keyctl read; then exit 1; fi
printf '\001\010\042\000\001\002\003\004Vendor\000System\000V1\000Demo\000\000\177\004\377\377\000\000' >dmi
[ "$(/rb/dmidecode --table dmi -s system-product-name)" = System ]
/rb/dmidecode --table dmi -t 1 | grep -q 'system-manufacturer: Vendor'
printf '\001\010\042\000\001\002\003\004Vendor\000' >short
if /rb/dmidecode --table short; then exit 1; fi
mkdir -p sys/devices/rfkill3 sys/devices/watchdog0 sys/class/watchdog sys/class/rfkill
ln -s ../../devices/watchdog0 sys/class/watchdog/watchdog0
ln -s ../../devices/rfkill3 sys/class/rfkill/rfkill3
echo wlan >sys/devices/rfkill3/type
echo phy-3 >sys/devices/rfkill3/name
echo 0 >sys/devices/rfkill3/soft
echo 1 >sys/devices/rfkill3/hard
/rb/rfkill --sysfs sys -rn | grep -q '^3 wlan phy-3 unblocked blocked$'
/rb/rfkill --sysfs sys list 3 | grep -q 'Hard blocked: yes'
if /rb/rfkill --sysfs sys unblock all; then exit 1; fi
echo demo >sys/devices/watchdog0/identity
echo inactive >sys/devices/watchdog0/state
echo 20 >sys/devices/watchdog0/timeout
/rb/wdctl --sysfs sys /dev/watchdog0 >wd
grep -q '^Identity: demo$' wd
grep -q '^Timeout: 20 seconds$' wd
if /rb/wdctl --sysfs sys /dev/watchdog1; then exit 1; fi
echo WAVE_ADMIN_PASS
)
