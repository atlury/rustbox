#!/bin/sh
# Disposable rootfs guest only. All changed priorities belong to test children.
set -eu
[ -x /rb/rustbox-primitives ] && [ -d /proc/1 ] || exit 1
mkdir /tmp/jobs-test
cd /tmp/jobs-test
mkdir "with space"
ln -s /bin/sleep "with space/sleep"
program="$PWD/with space/sleep"
"$program" 60 &
a=$!
/rb/setsid "$program" 60 &
b=$!
/rb/setpriv --reuid=3023 --regid=3023 --clear-groups /bin/sleep 60 &
c=$!
mkfifo hold
exec 9<>hold
printf '#!/bin/sh\nread value <&9\n' >watcher
chmod +x watcher
./watcher &
d=$!
sleep 1
[ "$(/rb/pidof -S, "$program")" = "$b,$a" ]
[ "$(/rb/pidof -s "$program")" = "$b" ]
[ "$(/rb/pidof -t -o "$b" "$program")" = "$a" ]
[ "$(/rb/pidof -x watcher)" = "$d" ]
if /rb/pidof -o "$a,$b" "$program"; then exit 1; fi
/rb/pidof -q "$program" >quiet
[ ! -s quiet ]
prio() { awk '{print $19}' "/proc/$1/stat"; }
if /rb/renice 12 "$a" invalid; then exit 1; fi
[ "$(prio "$a")" = 0 ]
/rb/renice --priority=4 "$a" "$b"
/rb/renice --relative 1 -p "$a"
POSIXLY_CORRECT=1 /rb/renice -n 2 -g "$b"
/rb/renice 7 -u 3023
[ "$(prio "$a")" = 5 ]
[ "$(prio "$b")" = 6 ]
[ "$(prio "$c")" = 7 ]
kill "$a" "$b" "$c" "$d"
wait "$a" || :
wait "$b" || :
wait "$c" || :
wait "$d" || :
exec 9>&-
if /rb/renice 4 "$a"; then exit 1; fi

mkdir earlier later
printf '#!/bin/sh\necho "first $1" >>actions\numask >>actions\n' >earlier/05-first
printf '#!/bin/sh\necho second >>actions\n' >earlier/10-second
printf '#!/bin/sh\necho overridden >>actions\n' >later/10-second
printf '#!/bin/sh\necho third >>actions\n' >later/20-third
printf '#!/bin/sh\necho ignored >>actions\n' >earlier/excluded.sh
chmod +x earlier/* later/*
touch earlier/15-note
ln -s 10-second earlier/11-link
/rb/run-parts --test --reverse earlier later >plan
printf 'later/20-third\nearlier/10-second\nearlier/05-first\n' >expected
cmp plan expected
/rb/run-parts --list earlier | grep -q '^earlier/15-note$'
/rb/run-parts --test --regex='[.]sh$' earlier | grep -q '^earlier/excluded.sh$'
[ ! -e actions ]
/rb/run-parts --arg='literal $x' --umask=077 earlier later
printf 'first literal $x\n0077\nsecond\nthird\n' >expected
cmp actions expected
printf '#!/bin/sh\nexit 23\n' >earlier/01-fail
chmod +x earlier/01-fail
if /rb/run-parts --exit-on-error earlier; then exit 1; fi
cmp actions expected
if /rb/run-parts earlier; then exit 1; fi
[ "$(tail -1 actions)" = second ]
# A script replacing a later path cannot retarget the preselected program.
mkdir pinned
printf '#!/bin/sh\nmv substitute pinned/b\n' >pinned/a
printf '#!/bin/sh\necho original\n' >pinned/b
printf '#!/bin/sh\necho substitute\n' >substitute
chmod +x pinned/* substitute
[ "$(/rb/run-parts pinned)" = original ]
mkdir plain
printf 'echo wrong >shell-fallback\n' >plain/not-a-script
chmod +x plain/not-a-script
if /rb/run-parts plain; then exit 1; fi
[ ! -e shell-fallback ]
echo WAVE_JOBS_PASS
