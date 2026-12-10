#!/usr/bin/env bash
# Toybox-precedence hostname donor-union differentials.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories || ${RBOX_GNU_ALLOW_HOST:-0} == 1 ]] \
    || { echo "hostname-donor-complex: isolated chroot required" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
toybox=${RBOX_TOYBOX:-/opt/src/toybox/toybox}
unshare_bin=${RBOX_GNU_UNSHARE:-/tools/unshare}
iterations=${RBOX_HOSTNAME_DONOR_FUZZ_ITERATIONS:-250}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
[[ -x $toybox ]] || { echo "hostname-donor-complex: Toybox oracle missing: $toybox" >&2; exit 2; }
root=$(mktemp -d /tmp/rbox-hostname-donor.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case() {
    cases=$((cases + 1)); set +e
    "$unshare_bin" -Ur -u /bin/bash -c '
        "$1" hostname localhost || exit
        shift
        exec "$@"
    ' _ "$toybox" "$toybox" hostname "$@" >"$root/t.out" 2>"$root/t.err"; ts=$?
    "$unshare_bin" -Ur -u /bin/bash -c '
        RBOX_LEGACY_HOSTNAME=1 "$1" hostname localhost || exit
        shift
        RBOX_LEGACY_HOSTNAME=1 exec "$@"
    ' _ "$rbox" "$rbox" hostname "$@" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $ts == "$rs" ]] && cmp -s "$root/t.out" "$root/r.out" \
        && cmp -s "$root/t.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL hostname donor case=%d argv=' "$cases"
        printf ' %q' "$@"; printf ' status=%s/%s\n' "$ts" "$rs"
        diff -u "$root/t.out" "$root/r.out" || true
        diff -u "$root/t.err" "$root/r.err" || true
    fi
}

run_case
run_case -s
run_case -d
run_case -f
run_case -sd
run_case -ds
run_case -bf
run_case -fb
run_case one two
run_case -s one two
run_case -- one two

compare_sequence() {
    local mode=$1 file=$2; cases=$((cases + 1)); set +e
    "$unshare_bin" -Ur -u /bin/bash -c '
        if [[ $2 == boot ]]; then "$1" hostname -bF "$3"; else "$1" hostname -F "$3"; fi
        status=$?; ((status == 0)) && "$1" hostname
        exit "$status"
    ' _ "$toybox" "$mode" "$file" >"$root/t.out" 2>"$root/t.err"; ts=$?
    "$unshare_bin" -Ur -u /bin/bash -c '
        if [[ $2 == boot ]]; then RBOX_LEGACY_HOSTNAME=1 "$1" hostname -bF "$3"; else RBOX_LEGACY_HOSTNAME=1 "$1" hostname -F "$3"; fi
        status=$?; ((status == 0)) && RBOX_LEGACY_HOSTNAME=1 "$1" hostname
        exit "$status"
    ' _ "$rbox" "$mode" "$file" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $ts == "$rs" ]] && cmp -s "$root/t.out" "$root/r.out" \
        && cmp -s "$root/t.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL hostname donor file=$mode status=$ts/$rs"
        diff -u "$root/t.out" "$root/r.out" || true
        diff -u "$root/t.err" "$root/r.err" || true
    fi
}
printf 'file.example.test\r\n\n' >"$root/name"
: >"$root/empty"
compare_sequence file "$root/name"
compare_sequence file "$root/empty"
compare_sequence boot "$root/empty"

cases=$((cases + 1)); set +e
"$unshare_bin" -Ur -u /bin/bash -c \
    '"$1" hostname "" && "$1" hostname -b requested.example && "$1" hostname' \
    _ "$toybox" >"$root/t.out" 2>"$root/t.err"; ts=$?
"$unshare_bin" -Ur -u /bin/bash -c \
    'RBOX_LEGACY_HOSTNAME=1 "$1" hostname "" && RBOX_LEGACY_HOSTNAME=1 "$1" hostname -b requested.example && RBOX_LEGACY_HOSTNAME=1 "$1" hostname' \
    _ "$rbox" >"$root/r.out" 2>"$root/r.err"; rs=$?
set -e
if [[ $ts == "$rs" ]] && cmp -s "$root/t.out" "$root/r.out" \
    && cmp -s "$root/t.err" "$root/r.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL hostname donor -b empty-host status=$ts/$rs"
    diff -u "$root/t.out" "$root/r.out" || true
    diff -u "$root/t.err" "$root/r.err" || true
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
options=(-s -d -f -b -sd -ds -bf -fb)
operands=(one two '' -)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 6; count=$REPLY
    for ((i=0; i<count; i++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 3
    if ((REPLY == 1)); then
        for ((i=0; i<2; i++)); do
            rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
        done
    fi
    run_case "${argv[@]}"
done

# BusyBox-only additions retained by the donor union. Toybox remains the
# authority for every overlapping short option and file-setting behavior.
for args in '-v' '--domain' '--fqdn'; do
    cases=$((cases + 1)); set +e
    "$unshare_bin" -Ur -u /bin/bash -c \
        'RBOX_LEGACY_HOSTNAME=1 "$1" hostname localhost && RBOX_LEGACY_HOSTNAME=1 "$1" hostname "$2"' \
        _ "$rbox" "$args" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $rs == 0 ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
done

printf 'hostname donor complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
