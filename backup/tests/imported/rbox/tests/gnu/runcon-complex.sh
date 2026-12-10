#!/usr/bin/env bash
# GNU Coreutils 9.11 runcon parser and disabled-SELinux differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ -f /etc/apk/repositories ]] || exit 2
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_RUNCON_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-runcon.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if "$runner" runcon "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL runcon case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,160p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_POSIXLY_CORRECT=1 "$runner" runcon "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL runcon POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,160p' "$root/result"
        fail=$((fail + 1))
    fi
}

run_case
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -r
run_case --role
run_case --role=
run_case -r role
run_case -r role command
run_case -t type command
run_case -u user command
run_case -l range command
run_case -c command
run_case context command
run_case context
run_case -r one -r two command
run_case -t one --type=two command
run_case -u one --user=two command
run_case -l one --range=two command
run_case -cc command
run_case -crrole command
run_case -c -r role -t type -u user -l range command
run_case --ro=role command
run_case --t=type command
run_case --u=user command
run_case --ra=range command
run_case --c command
run_case --h
run_case --v
run_case --r
run_case operand --help
run_case -- context command
run_case - command
run_case '' command
run_case context command --role ignored
run_case -r role command --help --version
run_case -c --compute command
run_case --compute=x command
run_case --role=x --role=y command
run_case --range=x --range=y command
run_posix_case operand --help
run_posix_case -r role command --unknown

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
tokens=(-c -cc -r -rrole -t -ttype -u -uuser -l -lrange -x -crrole
    --compute --role --role=role --type --type=type --user --user=user
    --range --range=range --ro=role --ra=range --r --help --version
    --help=x --version=x --unknown -- context command '' - '--help')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand_below 9; count=$REPLY
    for ((i=0; i<count; i++)); do
        rand_below "${#tokens[@]}"
        argv+=("${tokens[$REPLY]}")
    done
    run_case "${argv[@]}"
done
echo "GNU runcon complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
