#!/usr/bin/env bash
# GNU Coreutils 9.11 hostid/whoami parser, identity, and seeded differentials.
# Copyright (C) 1989-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "hostid-whoami-complex: chroot required" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_IDENTITY_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
root=$(mktemp -d /tmp/rbox-gnu-hostid-whoami.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case()
{
    local command=$1 posix=$2
    shift 2
    cases=$((cases + 1))
    if RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL %s case=%d posix=%d argv=' "$command" "$cases" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,120p' "$root/result"
    fi
}

for command in hostid whoami; do
    run_case "$command" 0
    run_case "$command" 0 --help
    run_case "$command" 0 --hel
    run_case "$command" 0 --version
    run_case "$command" 0 --vers
    run_case "$command" 0 --help=x
    run_case "$command" 0 --h=x
    run_case "$command" 0 --version=x
    run_case "$command" 0 --v=x
    run_case "$command" 0 --unknown
    run_case "$command" 0 -xy
    run_case "$command" 0 operand --help
    run_case "$command" 0 -- --
    run_case "$command" 1 operand --help
    run_case "$command" 1 operand --
    run_case "$command" 1 -- --
done

mkdir "$root/gnu-bin"
ln -s "$gnu_prefix/bin/hostid" "$root/gnu-bin/hostid"
ln -s "$gnu_prefix/bin/whoami" "$root/gnu-bin/whoami"
for command in hostid whoami; do
    for argument in normal --help --version; do
        set +e
        if [[ $argument == normal ]]; then
            env -i PATH="$root/gnu-bin" LC_ALL=C "$command" > /dev/full 2>"$root/gnu.err"
            gnu_status=$?
            env -i LC_ALL=C "$rbox" "$command" > /dev/full 2>"$root/rbox.err"
            rbox_status=$?
        else
            env -i PATH="$root/gnu-bin" LC_ALL=C "$command" "$argument" > /dev/full 2>"$root/gnu.err"
            gnu_status=$?
            env -i LC_ALL=C "$rbox" "$command" "$argument" > /dev/full 2>"$root/rbox.err"
            rbox_status=$?
        fi
        set -e
        cases=$((cases + 1))
        if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1))
            printf 'FAIL %s %s /dev/full status GNU=%s Rbox=%s\n' \
                "$command" "$argument" "$gnu_status" "$rbox_status"
            diff -u "$root/gnu.err" "$root/rbox.err" || true
        fi
    done
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --version --hel --vers --he --ver --help=x --version=x --h=x
    --v=x --unknown ---help -x -xy - '' extra --)
for command in hostid whoami; do
    for ((round = 0; round < iterations; round++)); do
        argv=()
        rand_below 7
        count=$REPLY
        for ((index = 0; index < count; index++)); do
            rand_below "${#pool[@]}"
            argv+=("${pool[$REPLY]}")
        done
        rand_below 2
        run_case "$command" "$REPLY" "${argv[@]}"
    done
done

printf 'hostid/whoami complex/fuzz: %d/%d passed (seed=%d, random=%d each)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
