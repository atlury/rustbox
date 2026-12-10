#!/usr/bin/env bash
# GNU Coreutils 9.11 uname option/behavior tests and seeded argv fuzzing.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "uname-complex: chroot required" >&2; exit 2; }
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
iterations=${RBOX_GNU_UNAME_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
root=$(mktemp -d /tmp/rbox-gnu-uname.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0
run_case() {
    local environment=$1; shift; cases=$((cases + 1)); local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=uname "$runner" uname "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else fail=$((fail + 1)); printf 'FAIL uname case=%d environment=%s argv=' "$cases" "$environment"; printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"; fi
}

run_case default
for option in -a -s -n -r -v -m -p -i -o -asnrvmpio --all --kernel-name --sysname \
    --nodename --kernel-release --release --kernel-version --machine --processor \
    --hardware-platform --operating-system --help --version --sys --node --mach --proc --oper; do
    run_case default "$option"
done
run_case default --kernel; run_case default --k; run_case default --h
run_case default --all=x; run_case default --unknown; run_case default -x; run_case default -sx
run_case default operand; run_case default operand --help; run_case default operand --version
run_case default operand -a; run_case default -- operand; run_case default one two
run_case posix operand --help; run_case posix operand --version; run_case posix operand -a
run_case posix --sys operand --kernel -

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
pool=(-a -s -n -r -v -m -p -i -o -asnrvmpio -x -sx --all --kernel-name --sysname
    --nodename --kernel-release --release --kernel-version --machine --processor
    --hardware-platform --operating-system --sys --node --mach --proc --oper
    --kernel --k --h --all=x --help --version --help=x --version=x --unknown --)
operands=(operand second - '' --help --version)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 10; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}"); done
    rand_below 4; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    # Exercise GNU getopt permutation by rotating an operand to the front.
    if ((${#argv[@]} > 1 && round % 3 == 0)); then last=${argv[-1]}; unset 'argv[-1]'; argv=("$last" "${argv[@]}"); fi
    if ((round % 2)); then environment=posix; else environment=default; fi
    run_case "$environment" "${argv[@]}"
done
printf 'uname complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
