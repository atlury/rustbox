#!/bin/sh
# Requires Linux devpts and the /rb command links in the disposable guest.
set -eu
work=$(mktemp -d /tmp/console-extra.XXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
/rb/cal Feb 2024 > leap
grep -Fx '25 26 27 28 29' leap
grep -Fx 'Su Mo Tu We Th Fr Sa' leap
/rb/cal -m 2 1900 > common
grep -Fx 'Mo Tu We Th Fr Sa Su' common
if grep -w 29 common; then exit 1; fi
/rb/cal 9 1752 | grep -Fx '       1  2 14 15 16'
/rb/cal -j 12 2000 | grep -w 366
/rb/cal -3 1 2024 | grep 'December 2023.*January 2024.*February 2024'
[ "$(/rb/cal 2024 | grep -c '^Su Mo')" -eq 4 ]
/rb/ncal 2 2024 | grep -Fx 'Th  1  8 15 22 29'
/rb/ncal -j 2 2024 | grep -Fx 'Th  32  39  46  53  60'
if /rb/cal 13 2024 >/dev/null; then exit 1; fi
case $(uname -m) in
    aarch64) size=400; offset=344; word=8 ;;
    x86_64) size=384; offset=340; word=4 ;;
    *) exit 1 ;;
esac
head -c "$size" /dev/zero >record
put() { printf "$2" | dd bs=1 of=record seek="$1" conv=notrunc 2>/dev/null; }
put 0 '\007'
put 4 'A\001'
put 8 'pts/4'
put 40 'xx12jane'
put 76 'testhost'
put "$offset" '\000\361\123\145'
put "$((offset+word))" '\100\342\001'
put "$((offset+2*word))" '\177\000\000\001'
/rb/utmpdump record >out
grep -Fx '[7] [00321] [xx12] [jane    ] [pts/4       ] [testhost            ] [127.0.0.1      ] [2023-11-14T22:13:20,123456+00:00]' out
[ "$(/rb/users record)" = jane ]
/rb/who record >active
grep -q '^jane ' active
put 0 '\002'
cat record >sessions
put 0 '\007'
cat record >>sessions
/rb/uptime sessions >summary
grep -q ' 1 user' summary
# A trailing fragment invalidates the summary, even after good records.
cat sessions >partial
n=1
while [ "$n" -lt "$size" ]; do
    printf '\000' >>partial
    for report in users who uptime; do
        rc=0
        /rb/"$report" partial >got 2>err || rc=$?
        [ "$rc" = 1 ] && [ ! -s got ] && grep -q 'truncated utmp' err || exit 1
    done
    n=$((n+1))
done
# A complete empty slot is valid and must leave the active user unchanged.
printf '\000' >>partial
[ "$(/rb/users partial)" = jane ]
/rb/who partial >got
cmp got active
/rb/uptime partial >summary
grep -q ' 1 user' summary
echo "UTMP_PASS $((size-1)) fragment lengths"
cat record record | /rb/utmpdump >twice
cat out out | cmp - twice
if printf x | /rb/utmpdump; then exit 1; fi
printf 'input-token\n' | /rb/script -qec 'test -t 0 && test -t 1 && test -t 2 && read -r line && test "$line" = input-token && printf received' transcript >screen
printf received | cmp - transcript
cmp screen transcript
# Install a single synthetic session only in this empty guest.
mkdir -p /var/run
put 8 'console'
(set -C; cat record >/var/run/utmp)
[ "$(/rb/logname </dev/console)" = jane ]
rm /var/run/utmp
/rb/script -qec '/rb/stty rows 37 cols 92 && /rb/stty size' sizes </dev/null >display
tr -d '\r' <sizes | grep -Fx '37 92'
echo TERMINAL_PASS
rc=0
/rb/script -qe -c 'printf done >&2; exit 23' -O second </dev/null >screen || rc=$?
[ "$rc" = 23 ]
printf done | cmp - second
if /rb/script -qc 'echo no' transcript </dev/null; then exit 1; fi
ln -s transcript link
if /rb/script -qc 'echo no' link </dev/null; then exit 1; fi
printf received | cmp - transcript
if /rb/script -qc 'echo no' </dev/null; then exit 1; fi
# Wait for the first editor frame before sending keys to the PTY.
editor_keys() {
    for i in $(seq 1 100); do [ -s frames ] && break; sleep .05; done
    printf 'ihello\033:wq\n'
}
editor_keys | timeout 12 /rb/script -qec '/rb/vi edited' frames >display
cmp frames display
grep -qF -- '-- INSERT --' frames
[ "$(cat edited)" = hello ]
echo EXTRA_CONSOLE_PASS
