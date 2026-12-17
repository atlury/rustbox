#!/bin/sh
# Disposable initramfs only. No disk or NIC attached.
set -eu
[ "$$" = 1 ] && [ -x /rb/rustbox-accounts ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/bin:/usr/bin:/usr/sbin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
trap 'echo NINE_FAIL; sleep 10' EXIT
umask 022
chmod 755 /
echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
echo 'sshd:x:80:80:sshd:/var/empty:/bin/false' >>/etc/passwd
printf 'root:x:0:\nsshd:x:80:\n' >/etc/group
/rb/useradd -u 3022 -d /tmp demo
/rb/useradd -r worker
/rb/useradd -M login
grep '^login:x:1000:1000:' /etc/passwd
! /rb/useradd -u 0 reserved || exit 1
! /rb/useradd demo || exit 1
! /rb/useradd -u 3022 conflict || exit 1
! /rb/passwd -u demo || exit 1
/rb/passwd -S demo | grep '^demo L '
/rb/rustbox-accounts passwd -S demo | grep '^demo L '
stty -g </dev/console >/tmp/tty
/rb/passwd demo </dev/console
stty -g </dev/console | cmp - /tmp/tty
cp /etc/shadow /tmp/before
! /rb/passwd demo </dev/console || exit 1
stty -g </dev/console | cmp - /tmp/tty
if printf '\n' | /rb/passwd --stdin demo; then exit 1; fi
cmp /tmp/before /etc/shadow
rm /tmp/before
/rb/passwd -S demo | grep '^demo P '
/rb/passwd -l demo
/rb/passwd -S demo | grep '^demo L '
/rb/passwd -u demo
/rb/passwd -e demo
/rb/passwd -S demo | grep '^demo P 0 '
[ "$(stat -c %a /etc/shadow)" = 600 ]
[ "$(/rb/sudo -n -u demo -- /bin/id -u)" = 3022 ]
[ "$(/rb/su -c 'id -g' demo)" = 3022 ]
! /rb/sudo -u demo /rb/useradd blocked || exit 1
! /rb/sudo -u root /bin/true || exit 1
[ "$(/rb/su - -c pwd demo)" = /tmp ]
echo ACCOUNTS_PASS
/rb/ip link set lo up
echo '0 0' >/proc/sys/net/ipv4/ping_group_range
/rb/ping -c 2 -W 2 127.0.0.1
/rb/ping -c 1 -W 2 ::1
(printf ack; sleep 2) | nc -l -p 9123 >/tmp/got &
pid=$!
sleep 1
printf 'a\000b\n' >/tmp/data
/rb/nc -w 3 127.0.0.1 9123 </tmp/data >/tmp/ack
wait "$pid"
cmp /tmp/data /tmp/got
[ "$(cat /tmp/ack)" = ack ]
echo PEER_PASS
for m in crc32c_generic libcrc32c nfnetlink nf_tables; do /rb/insmod "/$m.ko"; done
/rb/nft list tables
/rb/nft create table inet rbtest
/rb/nft list tables | grep '^table inet rbtest$'
! /rb/nft create table inet rbtest || exit 1
/rb/nft list chains
/rb/nft list sets
/rb/nft list tables inet | grep '^table inet rbtest$'
/rb/nft delete table inet rbtest
/rb/nft list tables >/tmp/tables
[ ! -s /tmp/tables ]
echo NFT_PASS
/rb/ssh-keygen -A
/rb/ssh-keygen -A
/rb/ssh-keygen -q -t ed25519 -N '' -C 'demo key' -f /root/demo
! /rb/ssh-keygen -t ed25519 -N '' -f /root/demo || exit 1
[ "$(stat -c %a /root/demo)" = 600 ]
/usr/bin/ssh-keygen -y -f /root/demo >/tmp/pub
cmp /root/demo.pub /tmp/pub
/usr/bin/ssh-keygen -l -f /root/demo.pub >/tmp/fp
/rb/ssh-keygen -l -f /root/demo.pub | cmp - /tmp/fp
/usr/bin/ssh-keygen -q -t ed25519 -N '' -C 'OpenSSH reference' -f /root/reference
/rb/ssh-keygen -y -f /root/reference >/tmp/ref
cmp /root/reference.pub /tmp/ref
chmod 644 /root/reference
! /rb/ssh-keygen -y -f /root/reference || exit 1
chmod 600 /root/reference
ln -s /root/demo /root/link
! /rb/ssh-keygen -y -f /root/link || exit 1
: >/root/taken.pub
! /rb/ssh-keygen -t ed25519 -N '' -f /root/taken || exit 1
[ ! -e /root/taken ]
echo KEYGEN_PASS
head -c 32 /dev/urandom | base64 | /rb/passwd --stdin demo
cp /root/demo.pub /etc/ssh/demo.pub
echo '127.0.0.1 localhost' >/etc/hosts
cat >/etc/ssh/sshd_config <<'CONFIG'
ListenAddress 127.0.0.1
Port 2222
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
LogLevel ERROR
AllowUsers demo
AuthorizedKeysFile /etc/ssh/demo.pub
DisableForwarding yes
CONFIG
/usr/sbin/sshd -D -e -f /etc/ssh/sshd_config &
sleep 1
echo "[127.0.0.1]:2222 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" >/root/known
echo "[127.0.0.1]:2222 $(cat /root/reference.pub)" >/root/other
client(){
    /rb/ssh -i /root/demo -p 2222 -o "UserKnownHostsFile=$1" demo@127.0.0.1 "$2"
}
if client /root/other true 2>/tmp/refusal;then exit 1;fi
grep 'host key mismatch' /tmp/refusal || { cat /tmp/refusal; exit 1; }
rc=0
client /root/known 'id -u; echo err >&2; exit 17' >/tmp/out 2>/tmp/err || rc=$?
cat /tmp/out /tmp/err
[ "$rc" = 17 ] && [ "$(cat /tmp/out)" = 3022 ] && [ "$(cat /tmp/err)" = err ] || exit 1
client /root/known 'head -c 1100000 /dev/zero' >/tmp/bulk
[ "$(wc -c </tmp/bulk)" -eq 1100000 ]
echo SSH_PASS
echo NINE_PASS
trap - EXIT
sleep 20
