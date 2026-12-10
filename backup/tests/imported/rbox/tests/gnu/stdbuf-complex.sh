#!/usr/bin/env bash
# Directed and deterministic option/operand differential testing for GNU stdbuf.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
iterations=${RBOX_GNU_STDBUF_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260904}
[[ -x $runner && -x $rbox ]] || exit 2

root=$(mktemp -d /tmp/rbox-stdbuf-complex.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0
fail=0
case_number=0

check() {
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stdbuf RBOX_GNU_RBOX="$rbox" \
        "$runner" stdbuf "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL stdbuf case %d:' "$case_number"
        printf ' <%q>' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
    fi
}

check
check --help
check --version
check -oL
check -iL /bin/true
check -o
check --output
check -x
check --unknown
check -o1
check -o1 missing-command
check -o1 /tmp
check -o1 /bin/true
check -o1 /bin/false
check -o1 /bin/echo hello -oL
check -- -o1 /bin/true
for mode in L l 0 00 1 1K 1KB 1KD 1KiB 1k 1kB 1kD 1kiB 1M 1MB 1MiB \
    1G K KB KD KiB k kB kD kiB E EB ED EiB R Q -1 +1 +K ' 1K' '1K ' x 1x Kx \
    'K ' 1R 1Q 9223372036854775807 9223372036854775808 \
    18446744073709551615 18446744073709551616; do
    check -o"$mode" /bin/true
done
check -i0 -oL -e0 /bin/sh -c 'printf "ok\n"'
check --out=1 /bin/true
check --o=1 /bin/true
check --e=0 /bin/false
check --in=0 /bin/true
check -o0 -oL -e1 /bin/echo repeated
check -ioL /bin/true
check -oe0 /bin/true
check --output=1 -- /bin/echo --help

state=$seed
random_below() {
    local limit=$1
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % limit))
}

options=(
    -i0 -i1 -iL -o0 -o1 -oL -e0 -e1 -eL -ioL -oe0 -i -o -e
    --input=0 --input=L --input --output=0 --output=1 --output=L
    --output=1K --output=1KB --output=1KiB '--output= 1K' '--output=1K '
    --output=K --output=Kx --output=1R --output=9223372036854775808
    --output --error=0 --error=L --error --in=0 --out=1 --e=0
    --help --version --help=x --version=x --unknown -x -xy --
)
commands=(/bin/true /bin/false /bin/echo missing-command /tmp)
trailing=(plain -oL --output=0 --help '' 'a b' $'a\nb')

for ((iteration = 0; iteration < iterations; iteration++)); do
    argv=()
    random_below 8
    option_count=$REPLY
    for ((index = 0; index < option_count; index++)); do
        random_below "${#options[@]}"
        argv+=("${options[REPLY]}")
    done
    random_below 5
    if ((REPLY != 0)); then
        random_below "${#commands[@]}"
        argv+=("${commands[REPLY]}")
        random_below 5
        trailing_count=$REPLY
        for ((index = 0; index < trailing_count; index++)); do
            random_below "${#trailing[@]}"
            argv+=("${trailing[REPLY]}")
        done
    fi
    check "${argv[@]}"
done

echo "GNU stdbuf complex: $pass pass, $fail fail (seed=$seed argv-fuzz=$iterations)"
((fail == 0))
