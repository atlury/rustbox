#!/usr/bin/env bash
# GNU Coreutils 9.11 comm option, record, order, effect, and fuzz comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_COMM_FUZZ_ITERATIONS:-2000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-comm.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"
printf '1\n3\n3\n3' >"$fixture/a"
printf '2\n2\n3\n3\n3' >"$fixture/b"
printf '0\n3\n1' >"$fixture/u1"
printf '2\n3\n1' >"$fixture/u2"
printf '\n\na\n' >"$fixture/blanks"
printf '\na\nb\n' >"$fixture/blanks2"
printf 'a\nb' >"$fixture/nofinal"
printf 'a\nb\n' >"$fixture/final"
printf '1\0003\0003\0003' >"$fixture/za"
printf '2\0002\0003\0003\0003' >"$fixture/zb"
printf '\000a\000b\000' >"$fixture/zblank"
printf '1\n2\n3\n' >"$fixture/stdin"
: >"$fixture/empty"
mkdir "$fixture/dir"
printf 'dash\n' >"$fixture/-dash"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=comm RBOX_GNU_FIXTURE="$fixture" \
        "$runner" comm "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL comm case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=comm RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
        "$runner" comm "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else
        printf 'FAIL comm POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_stdin_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=comm RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/stdin" \
        "$runner" comm "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else
        printf 'FAIL comm stdin case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Exact parser, comparison, delimiter, summary, ordering, and file failures.
run_case
run_case a
run_case a b extra
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x a b
run_case -123z a b
run_case --check-order=x a b
run_case --nocheck-order=x a b
run_case --total=x a b
run_case --zero-terminated=x za zb
run_case --output-delimiter
run_case --output-delimiter=, --output-delimiter=+ a b
run_case --output-delimiter=, --output-delimiter=, a b
run_case --output-delimiter= --output-delimiter= a b
run_case --output-delimiter= --output-delimiter=, a b
run_case a b
for options in -1 -2 -3 -12 -13 -23 -123 --total '--total -123' \
    --output-delimiter=, --output-delimiter=++ --output-delimiter=; do
    read -r -a words <<<"$options"
    run_case "${words[@]}" a b
done
for options in -z -z1 -z2 -z3 -z12 -z13 -z23 -z123 '--total -z' \
    '--total -z123 --output-delimiter=,' '-z --output-delimiter='; do
    read -r -a words <<<"$options"
    run_case "${words[@]}" za zb
done
run_case blanks blanks2
run_case nofinal final
run_case empty empty
run_case empty a
run_case a empty
run_case -123 empty a
run_case --total empty empty
run_case --check-order u1 u2
run_case --nocheck-order u1 u2
run_case u1 u2
run_case --check-order u1 empty
run_case --check-order empty u2
run_case missing b
run_case a missing
run_case dir b
run_case -- -dash empty
run_case a -1 b
run_posix_case a -1 b
run_posix_case -1 a b
run_posix_case a b --total
run_stdin_case - final
run_stdin_case final -
run_stdin_case -1 - final
run_stdin_case --total final -

# Stable random combinations include every option and unsafe-looking operand;
# files are tiny and no generated argv can block or mutate the fixture.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-1 -2 -3 -z -12 -13 -23 -123 -z123 --check-order --nocheck-order
    --output-delimiter= --output-delimiter=, --output-delimiter=++ --total
    --check --nocheck --output-delimiter --zero --help --version --unknown -x --)
pairs=('a b' 'empty a' 'a empty' 'blanks blanks2' 'nofinal final'
    'u1 u2' 'za zb' 'zblank za' 'missing b' 'a missing' 'dir b')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#pairs[@]}"; read -r first second <<<"${pairs[$REPLY]}"
    rand_below 4
    case $REPLY in
        0) argv+=("$first" "$second") ;;
        1) argv=("$first" "${argv[@]}" "$second") ;;
        2) argv+=("$first" "$second" extra) ;;
        3) argv+=("$first") ;;
    esac
    rand_below 3
    if ((REPLY == 0)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

echo "GNU comm complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
