#!/usr/bin/env bash
# GNU Coreutils 9.11 unlink parser, filesystem, and generated comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=$repo_root/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
iterations=${RBOX_GNU_UNLINK_FUZZ_ITERATIONS:-500}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $runner && -x $rbox && $iterations =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-unlink.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture" "$root/fixture/dir"
printf 'regular\n' >"$root/fixture/file"
printf 'dash\n' >"$root/fixture/-x"
printf 'space\n' >"$root/fixture/space file"
ln -s file "$root/fixture/link"
ln -s missing "$root/fixture/dangling"
pass=0 fail=0 cases=0

run_case()
{
    cases=$((cases + 1))
    local status=0
    local -a environment=(RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=unlink
        RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_FIXTURE="$root/fixture"
        RBOX_GNU_COMPARE_TREE=1)
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" unlink "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        status=$?
        fail=$((fail + 1))
        printf 'FAIL unlink case=%d status=%d argv=' "$cases" "$status"
        printf ' %q' "$@"; printf '\n'
        sed -n '1,240p' "$root/result"
    fi
    unset case_posix
}

run_case
run_case --help
run_case --h
run_case --he
run_case --version
run_case --v
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -
run_case --
run_case -- file
run_case file
run_case link
run_case dangling
run_case dir
run_case missing
run_case 'space file'
run_case -- -x
run_case file extra
run_case file --help
run_case missing --version
case_posix=1 run_case file --help
case_posix=1 run_case file -x
case_posix=1 run_case -- file

tokens=(--help --h --version --v --help=x --version=x --unknown -x - --
    file link dangling dir missing '-x' 'space file' extra '')
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=0; iteration<iterations; iteration++)); do
    argv=()
    rand_below 6; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#tokens[@]}"
        argv+=("${tokens[$REPLY]}")
    done
    rand_below 4
    ((REPLY == 0)) && case_posix=1
    run_case "${argv[@]}"
done

printf 'GNU unlink complex: %d pass, %d fail, directed=27, seed=%d, fuzz=%d\n' \
    "$pass" "$fail" "$seed" "$iterations"
((fail == 0))
