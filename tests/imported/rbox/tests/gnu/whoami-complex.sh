#!/usr/bin/env bash
# GNU Coreutils 9.11 whoami parser, identity, failure, and argv suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_WHOAMI:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/whoami}
iterations=${RBOX_GNU_WHOAMI_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-whoami.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/whoami"
ln -s "$rbox" "$root/rbox"
candidate=$root/rbox
gnu_path="$root/gnu-bin:/usr/bin:/bin"

pass=0 fail=0 case_number=0
run_case_environment() {
    local environment=$1
    shift
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        env -i PATH="$gnu_path" LC_ALL=C POSIXLY_CORRECT=1 whoami "$@" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=whoami "$candidate" whoami "$@" >"$root/ro" 2>"$root/re"
        rs=$?
    else
        env -i PATH="$gnu_path" LC_ALL=C whoami "$@" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=whoami "$candidate" whoami "$@" >"$root/ro" 2>"$root/re"
        rs=$?
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL whoami case=%d env=%s argv=' "$case_number" "$environment"
        printf ' %q' "$@"; printf ' status GNU=%d Rbox=%d\n' "$gs" "$rs"
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
run_case() { run_case_environment default "$@"; }
run_posix_case() { run_case_environment posix "$@"; }

run_case
run_case --help
run_case --h
run_case --he
run_case --hel
run_case --version
run_case --v
run_case --ve
run_case --vers
run_case --help=x
run_case --h=x
run_case --version=x
run_case --v=x
run_case --unknown
run_case ---help
run_case -x
run_case -xy
run_case -
run_case operand
run_case -- --help
run_case operand --help
run_case operand --version
run_posix_case operand --help
run_posix_case operand --
run_posix_case -- --help
run_posix_case --help operand
run_posix_case b --

for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] || argv+=("$argument")
    set +e
    env -i PATH="$gnu_path" LC_ALL=C whoami "${argv[@]}" >/dev/full 2>"$root/ge"; gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=whoami "$candidate" whoami "${argv[@]}" >/dev/full 2>"$root/re"; rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL whoami /dev/full=%s status=%d/%d\n' "$argument" "$gs" "$rs"
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
done

if command -v setpriv >/dev/null 2>&1 && [[ $(id -u) == 0 ]]; then
    case_number=$((case_number + 1))
    set +e
    env -i PATH="$gnu_path" LC_ALL=C setpriv --reuid=42424242 -- whoami >"$root/go" 2>"$root/ge"; gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=whoami setpriv --reuid=42424242 -- "$candidate" whoami >"$root/ro" 2>"$root/re"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL whoami unmapped-euid status=%d/%d\n' "$gs" "$rs"
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --h --he --hel --version --v --ve --vers --help=x --h=x
    --version=x --v=x --unknown ---help -x -xy -- - '' operand extra $'a\nb' $'a\tb' "a'b" 'a\b')
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2
    if ((REPLY)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

printf 'GNU whoami complex/fuzz: %d/%d passed (seed=%d random=%d)\n' "$pass" "$case_number" "$seed" "$iterations"
((fail == 0))
