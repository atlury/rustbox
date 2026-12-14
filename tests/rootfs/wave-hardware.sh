#!/bin/sh
# Disposable guest only. Check built-in PCI and optional virtual USB root hubs.
(
set -eu
[ -x /rb/lspci ] || exit 1
cd /tmp
set -- /sys/bus/pci/devices/*
if [ -e "$1/vendor" ]; then
    addr=${1##*/}
    vid=$(cat "$1/vendor")
    pid=$(cat "$1/device")
    class=$(cat "$1/class")
    class=${class#0x}
    class=${class%??}
    vid=${vid#0x}
    pid=${pid#0x}
    printf '%s  Guest Vendor\n\t%s  Guest Device\nC %s  Guest Class\n\t%s  Guest Subclass\n' "$vid" "$pid" "${class%??}" "${class#??}" >guest.ids
    /rb/lspci -Dn -s "$addr" >numeric
    grep -F "$addr $class: $vid:$pid" numeric
    /rb/lspci -Dn -s "$addr" -i guest.ids | cmp - numeric
    /rb/lspci -D -s "$addr" -i guest.ids | grep -F "$addr Guest Subclass: Guest Vendor Guest Device"
    /rb/lspci -Dnn -d "$vid:$pid" -i guest.ids | grep -F "$addr Guest Subclass [$class]: Guest Vendor Guest Device [$vid:$pid]"
    echo HARDWARE_PCI_PASS
else
    echo HARDWARE_PCI_SKIP
fi
if [ -e /xhci-pci.ko ]; then
    for m in usb-common usbcore xhci-hcd xhci-pci; do /bin/busybox insmod "/$m.ko"; done
    sleep 1
fi
if [ -e /sys/bus/usb/devices/usb1/idVendor ]; then
    vid=$(cat /sys/bus/usb/devices/usb1/idVendor)
    pid=$(cat /sys/bus/usb/devices/usb1/idProduct)
    printf '%s  Root Vendor\n\t%s  Root Hub\n' "$vid" "$pid" >usb.ids
    /rb/lsusb -i usb.ids -d "$vid:$pid" | grep -F "$vid:$pid Root Vendor Root Hub"
    /rb/lsusb -s 1:1 | grep -F "Bus 001 Device 001: ID $vid:$pid"
    if /rb/lsusb -s 999:999; then exit 1; fi
    echo HARDWARE_USB_PASS
else
    echo HARDWARE_USB_SKIP
fi
)
