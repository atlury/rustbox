#!/bin/sh
# Disposable PID 1 only. No block devices or forwarded ports.
set -eu
set -o pipefail
[ "$$" = 1 ] && [ -x /rb/rustbox-accounts ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/usr/bin:/usr/sbin:/sbin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /var/lib/dhcpcd /var/log /var/spool/mail /run/sshd
mount -t devpts devpts /dev/pts
mount -t proc proc /proc
mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
trap 'echo WAVE_FAIL; sleep 10' EXIT
chmod 755 /
umask 022
cd /tmp
cat >/etc/passwd <<'DB'
root:x:0:0:root:/root:/bin/sh
sshd:x:80:80:sshd:/var/empty:/bin/false
dhcpcd:x:81:81:dhcpcd:/var/empty:/bin/false
dnsmasq:x:82:82:dnsmasq:/var/empty:/bin/false
DB
printf 'root:x:0:\nsshd:x:80:\ndhcpcd:x:81:\ndnsmasq:x:82:\n' >/etc/group
for name in root sshd dhcpcd dnsmasq; do echo "$name:!:19000:0:99999:7:::"; done >/etc/shadow
chmod 600 /etc/shadow
for name in root sshd dhcpcd dnsmasq; do echo "$name:!::"; done >/etc/gshadow
chmod 600 /etc/gshadow
/rb/useradd -u 3022 demo
mkdir /home/demo
chown 3022:3022 /home/demo
getent passwd 3022 |grep '^demo:'
groupadd -g 4030 testers
usermod -aG testers demo
getent group testers |grep ':4030:demo$'
groupmod -n testing testers
chage -M 91 demo
grep '^demo:[^:]*:[0-9]*:[0-9]*:91:' /etc/shadow
if groupadd -g 4030 duplicate; then exit 1; fi
groupdel testing
/rb/useradd -u 3023 disposable
userdel disposable
if getent passwd disposable; then exit 1; fi
pwck -r
grpck -r
echo ACCOUNTS_PASS
test ! -L /bin/login
/rb/useradd -u 3024 waveuser
mkdir /home/waveuser
cat >/home/waveuser/.profile <<'PROFILE'
id -u >/home/waveuser/console-uid
exit
PROFILE
chown -R 3024:3024 /home/waveuser
/rb/passwd waveuser </dev/console
/rb/passwd -S waveuser
case $(uname -m) in
    x86_64) line=ttyS0 ;;
    aarch64) line=ttyAMA0 ;;
esac
/rb/agetty "$line" </dev/console
test "$(cat /home/waveuser/console-uid)" = 3024
echo LOGIN_PASS
timeout 6 /sbin/sulogin -t 2 "/dev/$line" >/tmp/rescue 2>&1 || :
cat /tmp/rescue

echo previous >log
printf '/tmp/log {\n rotate 1\n create 0600\n}\n' >rotate.conf
logrotate -s /tmp/state -f /tmp/rotate.conf
test "$(cat log.1)" = previous
test ! -s log
test "$(stat -c %a log)" = 600
echo LOGROTATE_PASS
for mod in af_packet veth dummy; do insmod "/$mod.ko"; done
/rb/ip link set lo up
ip-full link add rb0 type dummy
ip-full link set rb0 up
ip-full addr add 192.0.2.1/24 dev rb0
ip-full route add 198.51.100.0/24 via 192.0.2.2 dev rb0 table 100
ip-full rule add pref 1500 to 198.51.100.0/24 table 100
ip-full route get 198.51.100.1 |grep 'via 192.0.2.2 dev rb0'
ip-full rule del pref 1500
ip-full link del rb0
echo ROUTING_PASS
ln -s ../run /var/run
mkdir -p /run/netns
ip-full netns add server
ip-full link add lease0 type veth peer name srv0
ip-full link set srv0 netns server
ip-full -n server link set lo up
ip-full -n server addr add 192.0.2.1/24 dev srv0
ip-full -n server link set srv0 up
ip-full netns exec server dnsmasq --no-daemon --conf-file=/dev/null --port=0 --interface=srv0 --bind-interfaces \
    --dhcp-range=192.0.2.15,192.0.2.15,255.255.255.0,2m --dhcp-leasefile=/tmp/server.leases --no-ping &
dhcpserver=$!
sleep 1
kill -0 "$dhcpserver"
cat >/tmp/events <<'HOOK'
#!/bin/sh
echo "$reason $new_ip_address" >>/tmp/leases
HOOK
chmod 755 /tmp/events
dhcpcd -4 -B -d -c /tmp/events lease0 >dhcpcd.log 2>&1 &
client=$!
lease(){
    for i in $(seq 1 150); do
        if grep -q "^$1 192.0.2.15$" /tmp/leases 2>/dev/null; then return 0; fi
        kill -0 "$client" 2>/dev/null || break
        sleep .1
    done
    cat dhcpcd.log /tmp/leases
    exit 1
}
lease BOUND
# Check automatic T1 renewal and a separate explicit renewal.
for i in $(seq 1 95); do
    grep -q '^RENEW 192.0.2.15$' /tmp/leases && break
    sleep 1
done
grep '^RENEW 192.0.2.15$' /tmp/leases
echo T1_PASS
: >/tmp/leases
dhcpcd -4 -N lease0
lease RENEW
/rb/ip -4 addr show | grep '192.0.2.15/24'
kill "$client"
wait "$client" || :
kill "$dhcpserver"
ip-full netns del server
echo RENEW_PASS
iw --version
wpa_supplicant -g /run/wpa-global -B
wpa_cli -g /run/wpa-global ping |grep -x PONG
wpa_cli -g /run/wpa-global terminate |grep -x OK
echo WIFI_CONTROL_PASS
head -c 32 /dev/urandom | base64 | /rb/passwd --stdin demo
/rb/ssh-keygen -A
/rb/ssh-keygen -q -t ed25519 -N '' -f /root/client
cp /root/client.pub /etc/ssh/demo.pub
echo '127.0.0.1 localhost' >/etc/hosts
cat >/etc/ssh/sshd_config <<'CONFIG'
ListenAddress 127.0.0.1
Port 2222
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers demo
AuthorizedKeysFile /etc/ssh/demo.pub
DisableForwarding yes
CONFIG
/usr/sbin/sshd -D -e &
server=$!
sleep 1
echo "[127.0.0.1]:2222 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >/root/known
for cmd in /rb/ssh /usr/bin/openssh; do
    "$cmd" -i /root/client -p 2222 -o UserKnownHostsFile=/root/known demo@127.0.0.1 'id -u' |grep -x 3022
done
/usr/bin/openssh -tt -i /root/client -p 2222 -o UserKnownHostsFile=/root/known demo@127.0.0.1 'test -t 0 && tty' | grep /dev/pts/
kill "$server"
wait "$server" || :
echo SSH_PTY_PASS
echo WAVE_PASS
trap - EXIT
sleep 10
