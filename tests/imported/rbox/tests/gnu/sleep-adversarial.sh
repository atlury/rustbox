#!/usr/bin/env bash
# Adversarial duration, parser-size, signal, locale, and resource tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/sleep
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-sleep-adversarial.XXXXXX)
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
pass=0 fail=0

record()
{
    local name=$1
    shift
    if "$@"; then pass=$((pass + 1));
    else printf 'FAIL sleep adversarial: %s\n' "$name"; fail=$((fail + 1)); fi
}

compare()
{
    local gs=0 rs=0
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 "$gnu" "$@" \
        >"$root/gnu.out" 2>"$root/gnu.err" || gs=$?
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=sleep "$rbox" sleep "$@" \
        >"$root/rbox.out" 2>"$root/rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"
}

# Stay below Linux's per-argument ceiling while exercising linear parsing of
# an attacker-controlled subject sequence without proportional allocation.
printf '%0120000d' 0 >"$root/long-zero"
long_operand()
{
    local operand
    operand=$(<"$root/long-zero")
    (ulimit -v 24576; compare "$operand")
}
record long-zero-subject long_operand

# Many operands exercise accumulation and argv traversal with bounded memory.
many_operands()
{
    local -a args=()
    local index
    for ((index=0; index<10000; index++)); do args+=(0s); done
    (ulimit -v 24576; compare "${args[@]}")
}
record ten-thousand-operands many_operands

# Infinite sleeps are intentional resource amplification. Bound both oracles
# externally and require the same timeout status and empty output.
infinite_duration()
{
    local gs=0 rs=0
    timeout 0.05 "$gnu" inf >"$root/gnu.out" 2>"$root/gnu.err" || gs=$?
    timeout 0.05 "$rbox" sleep inf >"$root/rbox.out" 2>"$root/rbox.err" || rs=$?
    [[ $gs == 124 && $rs == 124 ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"
}
record externally-bounded-infinity infinite_duration

# A stop/continue cycle must not turn an interrupted relative wait into early
# success or an error.
stop_continue()
{
    local binary=$1 candidate=$2 pid status=0
    if [[ $candidate == yes ]]; then "$binary" sleep 0.1 &
    else "$binary" 0.1 & fi
    pid=$!
    sleep 0.02
    kill -STOP "$pid"
    sleep 0.05
    kill -CONT "$pid"
    wait "$pid" || status=$?
    [[ $status == 0 ]]
}
signal_case()
{
    stop_continue "$gnu" no && stop_continue "$rbox" yes
}
record interrupted-relative-wait signal_case

# cl_strtod accepts both the current locale radix and the C-locale fallback.
locale_case()
{
    env LC_ALL=fr_FR.utf8 "$gnu" 0,001
    env LC_ALL=fr_FR.utf8 "$rbox" sleep 0,001
    env LC_ALL=fr_FR.utf8 "$gnu" 0.001
    env LC_ALL=fr_FR.utf8 "$rbox" sleep 0.001
}
record locale-and-c-radix locale_case

printf 'GNU sleep adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
