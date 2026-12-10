#!/bin/bash
# Parser-, byte-, limit-, topology-, and output-aware GNU pathchk suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "pathchk-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
manifest=${RBOX_GNU_MANIFEST:-/root/rbox/tests/gnu/coreutils-9.11.tsv}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_PATHCHK:-$gnu_prefix/bin/pathchk}
gnu_build=${RBOX_GNU_BUILD:-/opt/src/coreutils-9.11/src}
iterations=${RBOX_GNU_PATHCHK_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
root=$(mktemp -d /tmp/rbox-gnu-pathchk.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir/sub" "$fixture/missing-parent"
printf data >"$fixture/file"
ln -s missing-target "$fixture/dangling"
ln -s dir "$fixture/dir-link"

pass=0 fail=0 cases=0
run_case() {
    cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_NATIVE=pathchk \
        RBOX_GNU_MANIFEST="$manifest" RBOX_GNU_PREFIX="$gnu_prefix" \
        RBOX_GNU_BUILD="$gnu_build" RBOX_GNU_RBOX="$rbox" RBOX_GNU_FIXTURE="$fixture" \
        "$runner" pathchk "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL pathchk case=%d argv=' "$cases"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,240p' "$root/result"
    fi
}

run_output_failure() {
    local option=$1 gstatus rstatus
    cases=$((cases + 1))
    set +e
    "$gnu" "$option" >/dev/full 2>"$root/gnu.err"; gstatus=$?
    _RBOX_TEST_NATIVE_COREUTILS=pathchk "$rbox" pathchk "$option" >/dev/full 2>"$root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL pathchk stdout-full option=$option GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
}

run_locale_case() {
    local locale=$1 operand=$2 gstatus rstatus
    cases=$((cases + 1))
    set +e
    (cd "$fixture" && LC_ALL="$locale" "$gnu" -p "$operand") \
        >"$root/gnu.out" 2>"$root/gnu.err"; gstatus=$?
    (cd "$fixture" && LC_ALL="$locale" _RBOX_TEST_NATIVE_COREUTILS=pathchk \
        "$rbox" pathchk -p "$operand") >"$root/rbox.out" 2>"$root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL pathchk locale=$locale operand=$(printf %q "$operand") GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
}

# Complete getopt_long surface, including canonical diagnostics and the
# leading '+' stop-at-first-operand state.
run_case
run_case --help
run_case --version
run_case --h
run_case --v
run_case --portability file
run_case --p file
run_case --portability=x file
run_case --po=x file
run_case --help=x
run_case --he=x
run_case --version=x
run_case --ver=x
run_case -p file
run_case -P file
run_case -pP file
run_case -Pp file
run_case -p=P file
run_case -x file
run_case -- file
run_case file --help
run_case file -p
run_case - file
run_output_failure --help
run_output_failure --version

# Empty names, leading hyphens, portable bytes, repeated separators, and
# boundary component/path lengths from the pinned configured constants.
run_case ''
run_case -p ''
run_case -P ''
run_case -P -- -
run_case -P -- a/-b
run_case -P -- a//-b///c
run_case -p portable/AZaz09._-/name
run_case -p $'bad\tname'
run_case -p $'bad\nname'
run_case -p $'bad\200name'
run_case -p -- $'\315\047\n'
if locale -a 2>/dev/null | grep -Fqix 'C.utf8'; then
    run_locale_case C.utf8 $'a/é'
    run_locale_case C.utf8 $'a/🦀'
    run_locale_case C.utf8 $'a/\xff\x80'
fi
name14=$(printf 'n%.0s' {1..14})
name15=$(printf 'n%.0s' {1..15})
name255=$(printf 'n%.0s' {1..255})
name256=$(printf 'n%.0s' {1..256})
path255=$(printf 'p%.0s' {1..255})
path256=$(printf 'p%.0s' {1..256})
run_case -p "$name14"
run_case -p "$name15"
run_case "$name15"
run_case "$name255"
run_case "$name256"
run_case -p "$path255"
run_case -p "$path256"
run_case "missing-parent/$name255"
run_case "missing-parent/$name256"

# lstat/pathconf topology and error precedence.
run_case file
run_case file/child
run_case dir
run_case dir/sub
run_case dir/missing
run_case dangling
run_case dangling/child
run_case dir-link/sub
run_case /dev/null
run_case /dev/null/child

# Seeded option/operand grammar with portable and deliberately hostile bytes.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=0; iteration<iterations; iteration++)); do
    rand_below 12; option_pick=$REPLY
    rand_below 10; operand_pick=$REPLY
    case $option_pick in
        0) options=() ;;
        1) options=(-p) ;;
        2) options=(-P) ;;
        3) options=(-pP) ;;
        4) options=(--portability) ;;
        5) options=(--p) ;;
        6) options=(--help) ;;
        7) options=(--version) ;;
        8) options=(--he=x) ;;
        9) options=(-x) ;;
        10) options=(-- -p) ;;
        *) options=(file -P) ;;
    esac
    case $operand_pick in
        0) operands=(file) ;;
        1) operands=(dir/sub) ;;
        2) operands=(dir/missing) ;;
        3) operands=(file/child) ;;
        4) operands=("name $iteration") ;;
        5) operands=("a/-$iteration") ;;
        6) operands=($'tab\tname') ;;
        7) operands=("$name15") ;;
        8) operands=("$name256") ;;
        *) operands=("multi/$iteration" file) ;;
    esac
    run_case "${options[@]}" "${operands[@]}"
done

echo "pathchk complex/fuzz: $pass/$cases passed (seed=$seed, random=$iterations)"
((fail == 0))
