#!/bin/sh
# Only for the disposable wave guest. No real firmware or user accounts.
(
set -eu
[ -x /rb/rustbox-primitives ] && [ -d /proc/1 ] || exit 1
mkdir /tmp/process-test
cd /tmp/process-test
rc=0
/rb/setsid -fw /bin/sh -c 'set -- $(cat /proc/$$/stat); [ "$1" = "$6" ] || exit 1; exit 19' || rc=$?
[ "$rc" = 19 ]
rc=0
/rb/time -p /bin/sh -c 'echo timed; exit 7' >out 2>timed || rc=$?
[ "$rc" = 7 ]
[ "$(cat out)" = timed ]
[ "$(grep -cE '^(real|user|sys) [0-9]+\.[0-9]+$' timed)" = 3 ]
/rb/setpriv --dump | grep -q '^NoNewPrivs:.*1$'
[ "$(/rb/setpriv --reuid=3022 --regid=3022 --clear-groups /bin/id -u)" = 3022 ]
if /rb/setpriv --reuid=3022 /bin/true; then exit 1; fi
# The process applets have no tracing privilege. Query a same-UID task.
: >held
ln held alias
/rb/setpriv --reuid=3022 --regid=3022 --clear-groups /bin/sleep 30 <held &
watched=$!
sleep 1
observe() { /rb/setpriv --reuid=3022 --regid=3022 --clear-groups "$@"; }
[ "$(observe /rb/lsns -n -p "$watched" -t mnt -o NS)" = "$(stat -Lc %i /proc/1/ns/mnt)" ]
/rb/top -bn2 -d 0.02 -p 1 >tasks
[ "$(grep -c '^ *1 ' tasks)" = 2 ]
observe /rb/pmap "$watched" >map
grep -q '^ total [1-9]' map
/rb/iostat -cdk 1 2 >io
[ "$(grep -c '^avg-cpu:' io)" = 2 ]
[ "$(grep -c '^Device ' io)" = 2 ]
observe /rb/fuser alias >holders 2>/dev/null
grep -q " $watched" holders
kill "$watched"
wait "$watched" || :
if observe /rb/fuser -s held; then exit 1; fi
# Non-executable empty regular fixture, inheritable flag only.
mkdir capfs
mount -t tmpfs -o noexec,nosuid tmpfs capfs
: >capfs/f
/rb/setcap cap_net_bind_service=i capfs/f
[ "$(/rb/getcap capfs/f)" = "capfs/f cap_net_bind_service=i" ]
/rb/setcap -v cap_net_bind_service=i capfs/f
ln -s f capfs/link
if /rb/setcap -r capfs/link; then exit 1; fi
/rb/setcap -r capfs/f
[ -z "$(/rb/getcap capfs/f)" ]
umount capfs
echo WAVE_PROCESS_PASS
guid=8be4df61-93ca-11d2-aa0d-00e098032b8c
mkdir efi
printf '\007\000\000\000\001\000\002\000' >efi/BootOrder-$guid
printf '\007\000\000\000\001\000\000\000\004\000R\000B\000\000\000\177\377\004\000' >efi/Boot0001-$guid
/rb/efivar --efivarfs efi -l | grep -q "^$guid-BootOrder$"
/rb/efivar --efivarfs efi -p -n "$guid-BootOrder" | grep -q '01 00 02 00$'
/rb/efibootmgr --efivarfs efi -v >inventory
grep -Fq 'BootOrder: 0001,0002' inventory
grep -Fq 'Boot0001* RB /7f.ff(4)' inventory
printf '\007\000\000\000\002' >efi/BootCurrent-$guid
if /rb/efibootmgr --efivarfs efi >/dev/null; then exit 1; fi
echo WAVE_EFI_PASS

mkdir -p source/nested
printf initial >source/nested/file
chmod 640 source/nested/file
ln -s nested/file source/link
/rb/rsync -ani source/ dest >changes
[ ! -e dest ]
grep -q '^>f' changes
/rb/rsync -a source/ dest
cmp source/nested/file dest/nested/file
[ "$(readlink dest/link)" = nested/file ]
[ "$(stat -c %a dest/nested/file)" = 640 ]
before=$(stat -c %i dest/nested/file)
/rb/rsync -ai source/ dest >changes
[ ! -s changes ]
[ "$(stat -c %i dest/nested/file)" = "$before" ]
ln dest/nested/file original
printf revised >source/nested/file
touch -r dest/nested/file source/nested/file
/rb/rsync -aci source/ dest >changes
grep -q '^>fc' changes
cmp source/nested/file dest/nested/file
[ "$(cat original)" = initial ]
echo newer >dest/nested/file
touch -t 200101010001 source/nested/file
/rb/rsync -au source/ dest
[ "$(cat dest/nested/file)" = newer ]
/rb/rsync -t source/nested/file copied
cmp copied source/nested/file
if /rb/rsync -a source/ source/loop; then exit 1; fi
[ ! -e source/loop ]
if /rb/rsync copied original/.; then exit 1; fi
if /rb/rsync copied original/; then exit 1; fi
ln -s original unsafe
if /rb/rsync copied unsafe; then exit 1; fi
[ "$(cat original)" = initial ]
if /rb/rsync -a source/ other:dest; then exit 1; fi
ln copied second
/rb/rsync -naiH copied second source multi >changes
grep -q '^hf' changes
[ ! -e multi ]
/rb/rsync -aH copied second source multi
cmp source/nested/file multi/source/nested/file
[ "$(stat -c %i multi/copied)" = "$(stat -c %i multi/second)" ]
/rb/rsync -aHi copied second source multi >changes
[ ! -s changes ]
echo changed >copied
/rb/rsync -aH copied second multi
cmp copied multi/second
[ "$(stat -c %i multi/copied)" = "$(stat -c %i multi/second)" ]
if /rb/rsync copied copied collide; then exit 1; fi
[ ! -e collide ]
touch -t 200201010101 multi/source
stamp=$(stat -c %Y multi/source)
/rb/rsync -aO source multi
[ "$stamp" = "$(stat -c %Y multi/source)" ]
if /rb/rsync --provider copied 'rsync://bad;name/files/out'; then exit 1; fi
if /rb/rsync --provider copied 'rsync://host/files/../out'; then exit 1; fi
# Merge the contents of two sources, their common nested directories,
# and a named file. Retain hard links across different input roots.
mkdir -p left/common/deep right/common/deep left/empty
printf alpha >left/a
printf beta >left/common/deep/b
printf gamma >right/common/deep/c
ln left/a right/hard
chmod 750 left/common
chmod 700 right/common
/rb/rsync -naH left/ right/. copied merged
[ ! -e merged ]
/rb/rsync -aH left/ right/. copied merged
cmp left/common/deep/b merged/common/deep/b
cmp right/common/deep/c merged/common/deep/c
cmp copied merged/copied
[ -d merged/empty ]
[ "$(stat -c %a merged/common)" = 750 ]
[ "$(stat -c %i merged/a)" = "$(stat -c %i merged/hard)" ]
/rb/rsync -aiH left/ right/. copied merged >changes
[ ! -s changes ]
/rb/rsync -a left/common right/common grouped
cmp grouped/common/deep/b left/common/deep/b
cmp grouped/common/deep/c right/common/deep/c
# Late collisions must not change earlier files or even create a target.
before=$(stat -c %i merged/a)
printf changed >left/a
printf conflicting >right/common/deep/b
if /rb/rsync -a left/ right/ merged; then exit 1; fi
if /rb/rsync -a left/ right/ refused; then exit 1; fi
[ ! -e refused ]
rm right/common/deep/b
mkdir right/common/deep/b
if /rb/rsync -a left/ right/ merged; then exit 1; fi
rmdir right/common/deep/b
ln -s ../copied right/escape
if /rb/rsync -a left/ right/ merged; then exit 1; fi
rm right/escape
if /rb/rsync -a left/ right/ left/nested; then exit 1; fi
[ ! -e left/nested ]
[ "$(cat merged/a)" = alpha ]
[ "$(stat -c %i merged/a)" = "$before" ]
echo WAVE_RSYNC_PASS
)
