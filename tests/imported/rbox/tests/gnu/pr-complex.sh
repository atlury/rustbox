#!/usr/bin/env bash
# GNU Coreutils 9.11 pr option behavior and seeded combination fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "pr-complex: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_PR_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-pr.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"
seq 1 140 >"$fixture/numbers"
printf 'one\ttwo\tthree\nwide-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ\nctrl\001\177end\nback\bspace\n' >"$fixture/mixed"
printf 'one\ttwo\nthree four\n' >"$fixture/tabs"
printf 'A1\nA2\n\f\nA3\nA4\n\f\fB1\n' >"$fixture/forms"
printf 'left1\nleft2\nleft3\n' >"$fixture/left"
printf 'right1\nright2\n' >"$fixture/right"
: >"$fixture/empty"
touch -d @1700000000 "$fixture"/*
pass=0 fail=0 cases=0
run_case()
{
    cases=$((cases+1))
    if RBOX_GNU_NATIVE=pr RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
        "$runner" pr "$@" >"$root/result" 2>&1; then pass=$((pass+1)); else
        fail=$((fail+1)); printf 'FAIL pr case=%d argv=' "$cases"; printf ' %q' "$@"; printf '\n'
        sed -n '1,240p' "$root/result"
    fi
}
run_stdin()
{
    local input=$1; shift; cases=$((cases+1))
    if RBOX_GNU_NATIVE=pr RBOX_GNU_STDIN="$fixture/$input" "$runner" pr "$@" >"$root/result" 2>&1; then pass=$((pass+1)); else
        fail=$((fail+1)); printf 'FAIL pr stdin=%q case=%d argv=' "$input" "$cases"; printf ' %q' "$@"; printf '\n'
        sed -n '1,240p' "$root/result"
    fi
}
run_posix()
{
    cases=$((cases+1))
    if RBOX_GNU_NATIVE=pr RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
        "$runner" pr "$@" >"$root/result" 2>&1; then pass=$((pass+1)); else
        fail=$((fail+1)); printf 'FAIL pr POSIX case=%d argv=' "$cases"; printf ' %q' "$@"; printf '\n'
        sed -n '1,240p' "$root/result"
    fi
}

run_case --help; run_case --version; run_case --he; run_case --ver
run_case -T numbers; run_case -t forms; run_case -f -l20 -D '%Y/%m/%d' -h HEADER numbers
run_case -2 -T numbers; run_case --columns=3 -T numbers; run_case -a -3 -T numbers
run_case -b -4 -l17 -f -D X numbers; run_case -m -T left right empty
run_case -J -S:--: -3 -T numbers; run_case -s: -w40 -3 -T numbers
run_case -n.3 -T numbers; run_case -n:7 -N -12 -T numbers
run_case -o5 -W28 -T mixed; run_case -w35 -m -T left right
run_case -e -i -T mixed; run_case -e.4 -i:5 -T mixed
run_case -c -T mixed; run_case -v -T mixed; run_case -d -l20 numbers
run_case +2:3 -l12 -f -D X numbers; run_case --pages=2:4 -l12 -D X forms
run_case -r missing numbers; run_case missing; run_case -m -3 left right
run_case -m -a left right; run_case -l0 numbers; run_case -W0 numbers
run_case --pages=0 numbers; run_case --columns=0 numbers; run_case -Z numbers
run_stdin numbers -T; run_stdin forms +2:4 -l12 -f -D X
run_stdin mixed -T -2 -n.4 -e -c
run_stdin tabs -l12 -F -S:--: - -d --columns=2 -e -i:5 -hH
run_posix tabs -d -e -w35 -n:7 -T --columns=2 -2 -hH
run_case -n:7 -3 -W72 tabs

RANDOM=$((seed&32767))
simple=(-T -t -a -b -d -c -v -e -i -n -n.3 -n:7 -o0 -o4 -r -W20 -W72 -w35 -l1 -l12 -l66 -f -F -J -S: -S:--: -s -s: -N1 -N-9 -DX -hH --pages=1:3 --columns=2)
files=(numbers mixed forms left right empty)
for ((round=0;round<iterations;round++)); do
    argv=()
    case $((RANDOM%4)) in
        0) for ((j=0;j<1+RANDOM%8;j++)); do argv+=("${simple[RANDOM%${#simple[@]}]}"); done; argv+=("${files[RANDOM%${#files[@]}]}") ;;
        1) argv+=(-T "-$((2+RANDOM%5))"); ((RANDOM%2)) && argv+=(-a); ((RANDOM%2)) && argv+=(-n.3); ((RANDOM%2)) && argv+=(-J -S:); argv+=(numbers) ;;
        2) argv+=(-m -T); ((RANDOM%2)) && argv+=(-J -S:); ((RANDOM%2)) && argv+=(-n.4); argv+=(left right empty) ;;
        3) argv+=("+$((1+RANDOM%4)):$((5+RANDOM%5))" -l12 -D X); ((RANDOM%2)) && argv+=(-f); argv+=(forms) ;;
    esac
    run_case "${argv[@]}"
done
printf 'pr complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail==0))
