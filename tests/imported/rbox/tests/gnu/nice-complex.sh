#!/usr/bin/env bash
# GNU Coreutils 9.11 nice parser/exec tests and seeded argv fuzzing.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || { echo "nice-complex: chroot required" >&2; exit 2; }
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
iterations=${RBOX_GNU_NICE_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-nice.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
native=$root/native-rbox
printf '#!/bin/bash\n_RBOX_TEST_NATIVE_COREUTILS=nice exec %q "$@"\n' "$rbox" >"$native"; chmod +x "$native"
pass=0 fail=0 cases=0
run_case() {
    local environment=$1; shift; cases=$((cases + 1)); local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" RBOX_GNU_RBOX="$native" "$runner" nice "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else fail=$((fail + 1)); printf 'FAIL nice case=%d environment=%s argv=' "$cases" "$environment"; printf ' %q' "$@"; printf '\n'; sed -n '1,240p' "$root/result"; fi
}

run_output_failure() {
    local stream=$1; shift
    local gstatus rstatus gnu=${RBOX_GNU_NICE:-/opt/gnu/coreutils-9.11/bin/nice}
    cases=$((cases + 1))
    set +e
    if [[ $stream == stdout ]]; then
        "$gnu" "$@" > /dev/full 2>"$root/gnu.err"; gstatus=$?
        "$rbox" nice "$@" > /dev/full 2>"$root/rbox.err"; rstatus=$?
        if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1)); echo "FAIL nice $stream-full case=$cases argv=$(printf ' %q' "$@")"
            echo "status GNU=$gstatus Rbox=$rstatus"; diff -u "$root/gnu.err" "$root/rbox.err" || true
        fi
    else
        "$gnu" "$@" >"$root/gnu.out" 2> /dev/full; gstatus=$?
        "$rbox" nice "$@" >"$root/rbox.out" 2> /dev/full; rstatus=$?
        if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.out" "$root/rbox.out"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1)); echo "FAIL nice $stream-full case=$cases argv=$(printf ' %q' "$@")"
            echo "status GNU=$gstatus Rbox=$rstatus"; diff -u "$root/gnu.out" "$root/rbox.out" || true
        fi
    fi
    set -e
}

run_case default; run_case default --help; run_case default --version
run_case default -n; run_case default -n x; run_case default -n 1
run_case default -n+1; run_case default -5; run_case default --5; run_case default -+5
run_case default --adjustment=1; run_case default --a=1; run_case default --adjustment; run_case default --a
run_case default --help=x; run_case default --version=x; run_case default --unknown
run_case default -x; run_case default -vn
run_case default /bin/true; run_case default /bin/false; run_case default -- /bin/true
run_case default -n 0 /bin/true; run_case default -n1 /bin/false
run_case default --adjustment=1 /bin/true; run_case default --a=-1 /bin/true
run_case default -999 /bin/true; run_case default --999 /bin/true
run_case default -n 999 /bin/true; run_case default -n -999 /bin/true
run_case default no-such-rbox-nice-command; run_case default /tmp
run_case default -- -x; run_case default /bin/echo -n hello
run_case posix /bin/true --version; run_case posix operand --help
run_output_failure stdout
run_output_failure stdout --help
run_output_failure stdout --version
run_output_failure stderr -n -1 /bin/true
run_output_failure stderr no-such-rbox-nice-command

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
options=(-n0 -n1 -n+1 -n-1 -n999 -n-999 -n -5 --5 -+5 --adjustment=0
    --adjustment=1 --adjustment=-1 --adjustment=999 --a=1 --adjustment --a
    --help --version --help=x --version=x --unknown -x -vn --)
commands=(/bin/true /bin/false /bin/echo no-such-rbox-nice-command /tmp)
trailing=(plain -n --help --version '' 'a b')
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#commands[@]}"; argv+=("${commands[$REPLY]}")
    rand_below 4; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#trailing[@]}"; argv+=("${trailing[$REPLY]}"); done
    if ((round % 2)); then environment=posix; else environment=default; fi
    run_case "$environment" "${argv[@]}"
done
printf 'nice complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
