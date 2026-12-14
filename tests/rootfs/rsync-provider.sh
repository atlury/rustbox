#!/bin/sh
# PID 1 of the disposable rsync interoperability guest only.
set -eu
[ "$$" = 1 ] && [ -x /rb/rsync ] && [ ! -e /etc/passwd ] || exit 1
export PATH=/bin:/usr/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
exec </dev/null >/dev/console 2>&1
trap 'echo WAVE_FAIL; sleep 5' EXIT
chmod 755 /
cd /tmp
ip link set lo up
mkdir server source
chown 1000:1000 server
cat >/etc/rsyncd.conf <<'CONF'
use chroot = no
reverse lookup = no
uid = 1000
gid = 1000
[files]
path = /tmp/server
read only = no
hosts allow = 127.0.0.1
CONF
/usr/libexec/rsync --version | head -1
/usr/libexec/rsync --daemon --no-detach --address=127.0.0.1 --port=4073 --config=/etc/rsyncd.conf &
pid=$!
sleep 1
kill -0 "$pid"
url=rsync://127.0.0.1:4073/files
printf 'version 1\n' >source/f
ln source/f source/link
/rb/rsync --provider -aHn source/ "$url/"
[ ! -e server/f ]
/rb/rsync --provider -aH source/ "$url/"
cmp server/f source/f
[ "$(stat -c %i server/f)" = "$(stat -c %i server/link)" ]
/rb/rsync --provider -aH "$url/" copy
cmp copy/link source/f
printf 'version 2\n' >source/f
touch -r server/f source/f
/rb/rsync --provider -aHc source/ "$url/"
cmp server/link source/f
rc=0
/rb/rsync --provider "$url/missing" failed || rc=$?
[ "$rc" = 23 ]
[ ! -e failed ]
kill "$pid"
wait "$pid" || :
mv /usr/libexec/rsync /usr/libexec/real
if /rb/rsync --provider "$url/" missing; then exit 1; fi
ln /rb/rustbox-primitives /usr/libexec/rsync
if /rb/rsync --provider "$url/" recursive; then exit 1; fi
echo WAVE_PASS
trap - EXIT
sleep 10
