#!/usr/bin/env bash
# GNU Coreutils 9.11 arch option, output-state, and seeded argv tests.
# Copyright (C) 2007-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "arch-complex: chroot required" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_ARCH_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
root=$(mktemp -d /tmp/rbox-gnu-arch.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case()
{
    local environment=$1
    shift
    cases=$((cases + 1))
    local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" "$runner" arch "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL arch case=%d environment=%s argv=' "$cases" "$environment"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,120p' "$root/result"
    fi
}

# Includes the complete behavior from upstream tests/misc/arch.sh.
run_case default
run_case default --
for option in --help --version --hel --ver; do run_case default "$option"; done
for option in --help=x --version=x --unknown -x -xy; do run_case default "$option"; done
run_case default operand
run_case default operand --help
run_case default -- operand
run_case default one two
run_case posix operand --help
run_case posix operand --version

# Strengthen close_stdout coverage beyond the upstream relation test.
mkdir "$root/gnu-bin"
ln -s "$gnu_prefix/bin/arch" "$root/gnu-bin/arch"
for option in --help --version; do
    set +e
    env -i PATH="$root/gnu-bin" LC_ALL=C arch "$option" > /dev/full 2>"$root/gnu.err"
    gnu_status=$?
    env -i LC_ALL=C "$rbox" arch "$option" > /dev/full 2>"$root/rbox.err"
    rbox_status=$?
    set -e
    cases=$((cases + 1))
    if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL arch %s /dev/full status GNU=%s Rbox=%s\n' \
            "$option" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --version --hel --ver --he --help=x --version=x --unknown -x -xy --)
operands=(operand second - '' --help --version)
for ((round = 0; round < iterations; round++)); do
    argv=()
    rand_below 8
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"
        argv+=("${pool[$REPLY]}")
    done
    rand_below 4
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    done
    if ((${#argv[@]} > 1 && round % 3 == 0)); then
        last=${argv[-1]}
        unset 'argv[-1]'
        argv=("$last" "${argv[@]}")
    fi
    ((round % 2)) && environment=posix || environment=default
    run_case "$environment" "${argv[@]}"
done

printf 'arch complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
