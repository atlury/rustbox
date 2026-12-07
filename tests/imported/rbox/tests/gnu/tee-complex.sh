#!/usr/bin/env bash
# Deterministic and seeded option/operand/effect differential suite for tee.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_tee=${RBOX_GNU_TEE:-/opt/gnu/coreutils-9.11/bin/tee}
iterations=${RBOX_GNU_TEE_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_tee && $iterations =~ ^[0-9]+$ \
    && $seed =~ ^[0-9]+$ ]] || exit 2
export RBOX_GNU_ALLOW_HOST_MUTATING=${RBOX_GNU_ALLOW_HOST_MUTATING:-1}
root=$(mktemp -d /tmp/rbox-gnu-tee.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture"
printf 'alpha\0beta\nsecond line\n' >"$root/input"
printf old >"$root/fixture/existing"
mkdir "$root/fixture/dir"
pass=0 fail=0 case_number=0
run_case()
{
    local environment=$1; shift
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_STDIN="$root/input" \
        RBOX_GNU_FIXTURE="$root/fixture" RBOX_GNU_COMPARE_TREE=1 \
            "$runner" tee "$@" >"$root/result" 2>&1
    else
        RBOX_GNU_STDIN="$root/input" RBOX_GNU_FIXTURE="$root/fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" tee "$@" >"$root/result" 2>&1
    fi
    status=$?
    set -e
    if ((status == 0)); then pass=$((pass + 1)); else
        echo "FAIL tee case=$case_number env=$environment argv=$(printf ' %q' "$@")"
        cat "$root/result"; fail=$((fail + 1))
    fi
}

run_case default
run_case default --help
run_case default --version
run_case default --help=x
run_case default --version=x
run_case default --unknown
run_case default -x
run_case default --append=x
run_case default --ignore-interrupts=x
run_case default --output-error=bad
run_case default --output-error=w
run_case default --output-error=e
run_case default --output-error=warn
run_case default --output-error=warn-n
run_case default --output-error=exit
run_case default --output-error=exit-n
run_case default --output-error
run_case default --output-error warn
run_case default --out=warn existing
run_case default -pfoo
run_case default -a existing out
run_case default -a existing -a out
run_case default -aip existing out
run_case default -p existing out
run_case default --output-error=warn-nopipe existing out
run_case default --output-error=exit-nopipe existing out
run_case default -- -
run_case default -- --append
run_case default existing --append
run_case posix existing --append
run_case default dir missing/child out
run_case default 'space name' $'line\nname'

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-a -i -p -ai -aip --append --ignore-interrupts --output-error
    --output-error=warn --output-error=warn-nopipe --output-error=exit
    --output-error=exit-nopipe --output-error=w --help --version --help=x
    --unknown -x --)
operands=(existing out-a out-b dir missing/child - --append 'space name' '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand_below 8; count=$((REPLY + 1))
    for ((i=0; i<count; i++)); do
        rand_below 3
        if ((REPLY == 0)); then rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
        else rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); fi
    done
    rand_below 2; [[ $REPLY == 0 ]] && environment=default || environment=posix
    run_case "$environment" "${argv[@]}"
done
echo "GNU tee complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
