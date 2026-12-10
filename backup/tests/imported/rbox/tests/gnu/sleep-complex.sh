#!/bin/bash
# GNU Coreutils 9.11 sleep duration/parser tests and seeded argv fuzzing.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/sleep
iterations=${RBOX_GNU_SLEEP_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-sleep.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0
run_case() {
    local environment=$1; shift; cases=$((cases + 1)); local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=sleep \
        "$runner" sleep "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else fail=$((fail + 1)); printf 'FAIL sleep case=%d environment=%s argv=' "$cases" "$environment"; printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"; fi
}

run_case default --help; run_case default --version; run_case default -x; run_case default --unknown
run_case default --help=x; run_case default --version=x
for duration in 0 0s 0m 0h 0d .0 0. +0 00e999 0x0p999 0e-9999 \
    0.0000000001 0.000001s 0.000001m 0.000000001d 0x0p-9999 \
    0x.002p1 0x0.01d 0x1p-1074 1e-9999; do run_case default "$duration"; done
run_case default 0 0s 0m 0h 0d; run_case default -- 0 -0 +0
run_case default nan; run_case default NaN; run_case default -- -1; run_case default -1
run_case default 0x; run_case default 0ms; run_case default ''; run_case default ' 0'
run_case default 0xp0; run_case default 0x.p0; run_case default 1e; run_case default 1e+
run_case default 'nan(payload)'; run_case default 'NaN(_)'
run_case default '0 '; run_case default 0,0; run_case default bad worse
run_case default infinity bad; run_case default INF bad; run_case default infinitys bad
run_case default 1e999 bad; run_case default 0x1p1024 bad
run_case default 0 --help; run_case default 0 --version; run_case default 0 -- --help; run_case default --
run_case posix 0 --help; run_case posix 0 --version; run_case posix --help 0
run_case posix 0 -- --version; run_case posix .0 -- -- 0d

run_output_failure() {
    cases=$((cases + 1))
    [[ -c /dev/full ]] || { echo 'sleep-complex: /dev/full must be a character device' >&2; exit 2; }
    mkdir -p "$root/full-bin"; ln -sf "$gnu" "$root/full-bin/sleep"
    set +e
    env -i PATH="$root/full-bin:/usr/bin:/bin" LC_ALL=C TZ=UTC0 sleep "$@" \
        >/dev/full 2>"$root/gnu.err"; gstatus=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=sleep \
        "$rbox" sleep "$@" >/dev/full 2>"$root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL sleep stdout-full case=$cases GNU=$gstatus Rbox=$rstatus argv=$(printf ' %q' "$@")"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
}
run_output_failure --help
run_output_failure --version

run_locale_duration() {
    local duration=$1; cases=$((cases + 1)); local gs=0 rs=0
    env -i PATH=/usr/bin:/bin LC_ALL=fr_FR.utf8 TZ=UTC0 "$gnu" "$duration" \
        >"$root/locale.gnu" 2>"$root/locale.gnu.err" || gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=fr_FR.utf8 TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=sleep \
        "$rbox" sleep "$duration" >"$root/locale.rbox" 2>"$root/locale.rbox.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/locale.gnu" "$root/locale.rbox" \
        && cmp -s "$root/locale.gnu.err" "$root/locale.rbox.err"; then pass=$((pass + 1))
    else fail=$((fail + 1)); echo "FAIL sleep locale case=$cases duration=$duration"; fi
}
for duration in 0,0 0.0 0,000001s 0.000001s; do run_locale_duration "$duration"; done

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
options=(--help --version --help=x --version=x --unknown -x --)
durations=(0 0s 0m 0h 0d .0 0. +0 -0 00e999 0x0p999 0e-9999
    0.0000000001 nan NaN -1 0x 0ms '' ' 0' '0 ' 0,0 bad --help --version)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#durations[@]}"; argv+=("${durations[$REPLY]}"); done
    if ((${#argv[@]} > 1 && round % 3 == 0)); then last=${argv[-1]}; unset 'argv[-1]'; argv=("$last" "${argv[@]}"); fi
    if ((round % 2)); then environment=posix; else environment=default; fi
    run_case "$environment" "${argv[@]}"
done
printf 'sleep complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
