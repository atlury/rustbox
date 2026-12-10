#!/usr/bin/env bash
# GNU Coreutils 9.11 pinky option, account, long-file, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "pinky-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_bin=/opt/gnu/coreutils-9.11/bin
gnu_pinky=$gnu_bin/pinky
iterations=${RBOX_GNU_PINKY_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_pinky && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-pinky.XXXXXX) || exit 2
fixture=$root/fixture
home=$root/home
mkdir -p "$fixture" "$home"
"$gnu_bin/cp" /etc/passwd "$root/passwd.backup"
cleanup()
{
    "$gnu_bin/cp" "$root/passwd.backup" /etc/passwd 2>/dev/null || true
    rm -rf "$root"
}
trap cleanup EXIT HUP INT TERM
printf 'rboxpinky:x:60001:60001:Rbox & User,Room 1:%s:/bin/sh\n' "$home" >>/etc/passwd
printf 'structural project\n' >"$home/.project"
printf 'first plan line\nsecond plan line\n' >"$home/.plan"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=pinky RBOX_GNU_STDIN="$fixture/empty" "$runner" pinky "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL pinky case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'
        sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete option surface, clusters, long abbreviations, and mode transitions.
run_case
run_case root
run_case nobody missing
run_case -s
run_case -f
run_case -w
run_case -i
run_case -q
run_case -b
run_case -h
run_case -p
run_case -fw
run_case -wiq
run_case -sfwiqbhp root
run_case -ls root
run_case -sl root
run_case --lookup
run_case --loo
run_case --lookup=x
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case -x
run_case --unknown
run_case -- root
run_case root -q
run_case -l

# Long account lookup, GECOS expansion, omission flags, and project/plan files.
run_case -l root
run_case -l nobody
run_case -l missing
run_case -l root nobody missing
run_case -lb root
run_case -lh root
run_case -lp root
run_case -lbhp root
run_case -l rboxpinky
run_case -lb rboxpinky
run_case -lh rboxpinky
run_case -lp rboxpinky
run_case -lbh rboxpinky
run_case -lbp rboxpinky

# close_stdout and bounded project/plan streaming.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_pinky" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" pinky "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL pinky /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full -l root

printf -v record '%*s' 999 ''
record=${record// /p}
set +o pipefail
"$gnu_bin/yes" "$record" | "$gnu_bin/head" -n 35000 >"$home/.plan"
set -o pipefail
gstatus=0 rstatus=0
(ulimit -v 24576; LC_ALL=C "$gnu_pinky" -lbh rboxpinky >/dev/null) || gstatus=$?
(ulimit -v 24576; LC_ALL=C "$rbox" pinky -lbh rboxpinky >/dev/null) || rstatus=$?
if [[ $gstatus == 0 && $rstatus == 0 && $("$gnu_bin/stat" -c %s "$home/.plan") == 35000000 ]]; then
    pass=$((pass + 1))
else
    echo "FAIL pinky bounded plan streaming status=$gstatus/$rstatus"
    fail=$((fail + 1))
fi

# Stable randomized short/long mode and account combinations.
options=(-s -l -f -w -i -q -b -h -p -sf -wiq -bhlp -ls -sl -lq -ql
    --lookup --loo --help --version --help=x --version=x --lookup=x --unknown -x --)
users=(root nobody missing rboxpinky '' - -l --lookup --help 'a b')
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration = 0; iteration < iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    for ((i = 0; i < option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[REPLY]}"); done
    rand_below 6; user_count=$REPLY
    for ((i = 0; i < user_count; i++)); do rand_below "${#users[@]}"; argv+=("${users[REPLY]}"); done
    run_case "${argv[@]}"
done

printf 'pinky-complex: %d passed, %d failed (seed=%s iterations=%s)\n' \
    "$pass" "$fail" "$seed" "$iterations"
((fail == 0))
