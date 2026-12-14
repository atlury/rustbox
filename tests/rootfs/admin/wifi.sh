#!/bin/sh
# PID 1 of the diskless, NIC-less QEMU fixture only.
set -eu
[ "$$" = 1 ] && [ -x /rb/insmod ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/usr/bin:/sbin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
trap 'echo WIFI_FAIL; sleep 5' EXIT
grep -qw rb_wifi=1 /proc/cmdline
[ "$(ls /sys/class/net)" = lo ]
umask 077
for module in $(cat /modules); do
    echo "loading $module"
    /rb/insmod "/mods/$module.ko"
done
[ -e /sys/module/mac80211_hwsim ]
[ -d /sys/class/net/wlan0 ]
[ -d /sys/class/net/wlan1 ]
# Distinct network namespaces prevent a same-host route from satisfying ping.
client_mac=$(cat /sys/class/net/wlan1/address)
/rb/unshare -mn /bin/sh -ec 'mount -t sysfs sysfs /sys; touch /run/ready; exec sleep 90' &
keeper=$!
for n in $(seq 1 60); do
    if [ -e /run/ready ]; then break; fi
    sleep .1
done
[ -e /run/ready ]
peer() { /rb/nsenter -t "$keeper" -mn "$@"; }
iw phy phy1 set netns "$keeper"
[ ! -e /sys/class/net/wlan1 ]
[ "$(peer cat /sys/class/net/wlan1/address)" = "$client_mac" ]
peer iw dev wlan1 info
key=$(/rb/mcookie)
cat >/run/ap.conf <<EOF
interface=wlan0
driver=nl80211
ctrl_interface=/run/ap
ssid=rustbox-sim
hw_mode=g
channel=1
wpa=2
wpa_passphrase=$key
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
cat >/run/sta.conf <<EOF
ctrl_interface=/run/sta
p2p_disabled=1
network={
    ssid="rustbox-sim"
    scan_freq=2412
    key_mgmt=WPA-PSK
    proto=RSN
    pairwise=CCMP
    psk="$key"
}
EOF
unset key
hostapd -B -P /run/ap.pid /run/ap.conf
peer wpa_supplicant -B -i wlan1 -D nl80211 -c /run/sta.conf
station() { wpa_cli -i wlan1 -p /run/sta "$@"; }
access_point() { hostapd_cli -i wlan0 -p /run/ap "$@"; }
await_state() {
    for n in $(seq 1 150); do
        station status >/run/status
        if grep -qx "wpa_state=$1" /run/status; then return; fi
        sleep .1
    done
    cat /run/status
    exit 1
}
associated() {
    await_state COMPLETED
    cat /run/status
    grep -qx 'ssid=rustbox-sim' /run/status
    grep -qx 'key_mgmt=WPA2-PSK' /run/status
    grep -qx 'pairwise_cipher=CCMP' /run/status
    bssid=$(cat /sys/class/net/wlan0/address)
    grep -qx "bssid=$bssid" /run/status
    peer iw dev wlan1 link | grep -F "Connected to $bssid"
    access_point sta "$client_mac" | grep -F '[AUTHORIZED]'
}
associated
station disconnect | grep -x OK
await_state DISCONNECTED
peer iw dev wlan1 link | grep -F 'Not connected'
station reconnect | grep -x OK
associated
ip addr add 192.0.2.1/24 dev wlan0
peer ip addr add 192.0.2.2/24 dev wlan1
peer ping -c 2 -W 3 192.0.2.1 >/run/ping
cat /run/ping
grep -Fq '2 packets transmitted, 2 packets received, 0% packet loss' /run/ping
station terminate | grep -x OK
kill "$(cat /run/ap.pid)"
for n in $(seq 1 100); do
    if [ ! -e /run/ap/wlan0 ] && [ ! -e /run/sta/wlan1 ]; then break; fi
    sleep .1
done
[ ! -e /run/ap/wlan0 ] && [ ! -e /run/sta/wlan1 ] || exit 1
kill "$keeper"
wait "$keeper" 2>/dev/null || :
echo WIFI_ASSOC_PASS
trap - EXIT
sleep 10
