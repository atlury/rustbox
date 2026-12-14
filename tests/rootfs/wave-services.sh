#!/bin/sh
set -eu
/rb/syslogd -n -O /tmp/messages &
logs=$!
for i in $(seq 1 60); do [ -S /dev/log ] && break; sleep .1; done
[ -S /dev/log ]
/rb/logger -t fixture -p daemon.info hello
/rb/klogd -n &
kernel=$!
echo wave-kernel >/dev/kmsg
sleep 1
grep -F '<30>fixture: hello' /tmp/messages
grep -F 'kernel: wave-kernel' /tmp/messages
kill "$kernel" "$logs"
wait "$kernel" || :
wait "$logs" || :
echo LOGGING_PASS
cat >/tmp/test-login <<'LOGIN'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = waveuser ] && [ -t 0 ]
LOGIN
chmod 755 /tmp/test-login
/rb/getty -l /tmp/test-login - </dev/console
/rb/agetty -l /tmp/test-login - </dev/console
echo GETTY_PASS
/wave-clock &
server=$!
for i in $(seq 1 60); do [ -f /tmp/clock.ready ] && break; sleep .1; done
/rb/ntpdig -p 39123 127.0.0.1 | grep 'stratum 2'
/rb/ntpdig -S -p 39123 127.0.0.1
if /rb/ntpdig -p 39123 127.0.0.1; then exit 1; fi
wait "$server"
echo SNTP_PASS
ln -s /rb/ip /sbin/ip
for m in failover net_failover virtio_net; do insmod "/$m.ko"; done
/rb/udhcpc -q -i eth0
/rb/ip -4 addr show | grep '10.0.2.15/24'
# Restricted slirp supplies no gateway. Check the kernel's on-link route.
/rb/ip -4 route show >/tmp/routes
cat /tmp/routes
grep '10.0.2.0/24 dev eth0' /tmp/routes
echo DHCP_PASS
# The guest already has BusyBox. Verify the optional links only on our own LAN.
test "$(readlink /usr/bin/arping)" = ../../bin/busybox
test "$(readlink /usr/bin/traceroute)" = ../../bin/busybox
/usr/bin/traceroute -n -m 1 -q 1 -w 1 127.0.0.1 2>&1 | grep -E '^ *1 +127[.]0[.]0[.]1'
insmod /af_packet.ko
/usr/bin/arping -D -c 1 -w 2 -I eth0 10.0.2.15
echo EXTERNAL_NET_PASS
