#!/bin/sh
# Disposable initramfs only. Check traffic on loopback independently of nft output.
(
set -eu
[ -f /nf_tables.ko ] && [ -x /rb/nft ] && grep -q 'rdinit=/init' /proc/cmdline || exit 1
for m in crc32c_generic libcrc32c nfnetlink nf_tables; do
    if [ ! -d "/sys/module/$m" ]; then
        /bin/busybox insmod "/$m.ko"
        loaded="$m ${loaded:-}"
    fi
done
ping_lo() { /bin/busybox ping -c 1 -W 1 127.0.0.1; }
n=/rb/nft
ping_lo
$n create table inet rb_local
trap '$n delete table inet rb_local' EXIT
$n list tables | grep '^table inet rb_local$'
if $n create table inet rb_local; then exit 1; fi
if $n add chain inet rb_local bad '{ type filter hook input priority 0; policy wrong; }'; then exit 1; fi
if $n list chain inet rb_local bad; then exit 1; fi
$n add chain inet rb_local plain
$n list chain inet rb_local plain | grep 'chain plain'
$n delete chain inet rb_local plain
if $n list chain inet rb_local plain; then exit 1; fi
$n create chain inet rb_local input '{ type filter hook input priority 0; policy drop; }'
$n add chain inet rb_local input '{ type filter hook input priority 0; }'
$n list chains | grep '^chain inet rb_local input$'
$n list chain inet rb_local input | grep 'hook input priority 0; policy drop;'
if $n add rule inet rb_local input accept junk; then exit 1; fi
if ping_lo; then exit 1; fi
$n add rule inet rb_local input accept
$n add rule inet rb_local input drop
$n list chain inet rb_local input >/tmp/wave-rules
[ "$(awk '/^[[:space:]]*(accept|drop)$/ {print $1}' /tmp/wave-rules)" = "$(printf 'accept\ndrop')" ]
ping_lo
$n delete chain inet rb_local input
$n add chain inet rb_local input '{ type filter hook input priority filter; }'
$n list chain inet rb_local input | grep 'hook input priority 0; policy accept;'
ping_lo
$n add rule inet rb_local input drop
if ping_lo; then exit 1; fi
$n delete table inet rb_local
trap - EXIT
ping_lo
# Single-family hooks must leave packets of the other family alone.
ping6_lo() { /bin/busybox ping6 -c 1 -W 1 ::1; }
ping6_lo
for af in ip ip6; do
    $n create table "$af" rb_local
    trap '$n delete table "$af" rb_local' EXIT
    $n add chain "$af" rb_local input '{ type filter hook input priority 0; }'
    $n add rule "$af" rb_local input drop
    $n list chain "$af" rb_local input | grep '^[[:space:]]*drop$'
    if [ "$af" = ip ]; then
        if ping_lo; then exit 1; fi
        ping6_lo
    else
        if ping6_lo; then exit 1; fi
        ping_lo
    fi
    $n delete table "$af" rb_local
    trap - EXIT
done
ping6_lo
for m in ${loaded:-}; do /bin/busybox rmmod "$m"; done
echo NFT_FILTER_PASS
)
