#!/bin/sh
# Private QEMU initramfs only. The reference setup uses an unattached dummy port.
(
set -eu
[ -f /dummy.ko ] && [ -x /rb/bridge ] && grep -q 'rdinit=/init' /proc/cmdline || exit 1
for m in llc stp bridge dummy; do
    if [ ! -d "/sys/module/$m" ]; then /bin/busybox insmod "/$m.ko"; fi
done
/rb/ethtool lo | grep 'Link detected: yes'
/rb/tc qdisc show dev lo | grep '^qdisc noqueue 0: dev lo root$'
if /rb/ethtool not_present; then exit 1; fi
if /rb/tc qdisc show dev not_present; then exit 1; fi
if /rb/bridge link show dev not_present; then exit 1; fi
if /rb/ethtool ../dev; then exit 1; fi
if /rb/tc qdisc add dev lo; then exit 1; fi
if /rb/bridge link set dev lo; then exit 1; fi
brctl addbr rbbr0
brctl addif rbbr0 dummy0
/rb/ip link set dev rbbr0 up
/rb/ip link set dev dummy0 up
/rb/bridge link show dev dummy0 | grep 'dummy0: mtu 1500 master rbbr0 state forwarding'
/rb/bridge link show dev lo >/tmp/ports
[ ! -s /tmp/ports ]
/rb/ethtool dummy0 | grep 'Link detected: yes'
/rb/ip link set dev dummy0 down
/rb/ethtool dummy0 | grep 'Link detected: no'
/rb/bridge link | grep 'dummy0: mtu 1500 master rbbr0 state disabled'
brctl delif rbbr0 dummy0
/rb/bridge link show dev dummy0 >/tmp/ports
[ ! -s /tmp/ports ]
/rb/ip link set dev rbbr0 down
brctl delbr rbbr0
echo LINK_REPORTS_PASS
)
