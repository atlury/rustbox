#!/usr/bin/env bash
# GNU Coreutils 9.11 shuf parser, permutation, range, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_shuf=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/shuf
iterations=${RBOX_GNU_SHUF_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && -x $rbox && -x $gnu_shuf && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-shuf.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf 'alpha\nbeta\n\ngamma\nlast' >"$fixture/input"
printf 'alpha\0beta\0\0gamma\0last' >"$fixture/nul-input"
: >"$fixture/empty"
dd if=/dev/zero bs=1048576 count=1 2>/dev/null >"$fixture/random"
printf '\0' >"$fixture/short-random"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shuf RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        RBOX_GNU_STDIN="$fixture/input" "$runner" shuf "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL shuf case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'
        sed -n '1,360p' "$root/result"; fail=$((fail + 1))
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shuf RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_STDIN="$fixture/input" \
        "$runner" shuf "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL shuf POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
}
run_nul_stdin()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shuf RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        RBOX_GNU_STDIN="$fixture/nul-input" "$runner" shuf "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL shuf NUL case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
}
run_prefix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shuf RBOX_GNU_PREFIX_BYTES=4096 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_STDIN="$fixture/input" \
        "$runner" shuf "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL shuf prefix case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
}
run_large()
{
    local large=$root/large-fixture
    mkdir "$large"
    # Exceed GNU's 8 MiB reservoir threshold with fixed-width records.
    awk 'BEGIN { for (i=0; i<700000; i++) printf "%011d\n", i }' >"$large/large-input"
    dd if=/dev/zero bs=1048576 count=4 2>/dev/null >"$large/random"
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shuf RBOX_GNU_FIXTURE="$large" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" shuf -n7 --random-source=random large-input >"$root/result" 2>&1; then pass=$((pass + 1))
    else echo "FAIL shuf reservoir case=$case_number"; sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
    if (ulimit -v 24576; "$rbox" shuf -n7 --random-source="$large/random" "$large/large-input" >/dev/null); then
        pass=$((pass + 1))
    else
        echo "FAIL shuf bounded reservoir memory case=$case_number"
        fail=$((fail + 1))
    fi
}

# Complete getopt grammar, abbreviations, clusters, permutation, and errors.
run_case --help
run_case --version
run_case --ver
run_case --ec --random-source=random a b c
run_case --inp=1-4 -n2 --random-source=random
run_case --head=2 -e --random-source=random a b c
run_case --out=out -e --random-source=random a b c
run_case --rand=random -e a b c
run_case --rep -n4 -e --random-source=random a b
run_case --zero -e --random-source=random a '' b
run_case -erz -n5 --random-source=random a b
run_case -n2e --random-source=random a b c
run_case -oout -e --random-source=random a b c
run_case -i1-9n2 --random-source=random
run_case input -n2 --random-source=random
run_case -n2 --random-source=random -- input
run_case -n2 -- -e
run_case --r
run_case --he
run_case --help=x
run_case --version=x
run_case --echo=x
run_case --repeat=x
run_case --zero-terminated=x
run_case --unknown
run_case -x
run_case -ex
run_case -i
run_case -n
run_case -o
run_case --input-range
run_case --head-count
run_case --output
run_case --random-source

# Mode conflicts, duplicate policy, operand counts, and zero-count no-read rule.
run_case -e -i1-3
run_case -i1-3 operand
run_case input second
run_case -i1-2 -i3-4
run_case -oout -oout -e --random-source=random a b
run_case -oout -oother -e --random-source=random a b
run_case --random-source=random --random-source=random -e a b
run_case --random-source=random --random-source=short-random -e a b
run_case -n0 missing --random-source=random
run_case -n0 dir --random-source=random
run_case -n0 -r -e --random-source=random
run_case -n1 -r -e --random-source=random

# Count and range grammar, minimum repeated count, and machine boundaries.
for count in 0 1 2 3 10 +2 0002 18446744073709551615 18446744073709551616 999999999999999999999999; do
    run_case -e -n "$count" --random-source=random a b c d
done
for count in '' -1 1x 0x2 ' 2' '2 '; do run_case -n "$count" -e --random-source=random a b; done
run_case -n10 -n3 -n20 -i0-9 --random-source=random
for range in 0-0 1-9 +1-+3 0001-0004 18446744073709551615-18446744073709551615 1-18446744073709551615 0-999999999999; do
    run_case -n2 -i "$range" --random-source=random
done
for range in 1 A 1- 1-A -1-2 2-1 0-18446744073709551615 18446744073709551616-18446744073709551616 1-2-3; do
    run_case -i "$range"
done

# Newline/NUL records, empty records, unterminated tails, files, and output effects.
run_case --random-source=random input
run_case -n3 --random-source=random input
run_case -n20 --random-source=random input
run_case -n2 --random-source=random empty
run_case -z -n4 --random-source=random nul-input
run_nul_stdin -z -n4 --random-source=random
run_case -z -e -n4 --random-source=random alpha '' beta gamma
run_case -o out --random-source=random input
run_case --output=input --random-source=random input
run_case --output=dir -e --random-source=random a
run_case --random-source=missing -e a
run_case --random-source=missing missing
run_case --random-source=short-random -e a b c d e f g h i j

# Deterministic randperm dense/sparse paths and bounded repeat behavior.
for high in 1 2 15 255 256 999 131071 131072 999999999999 18446744073709551615; do
    run_case -n2 -i1-"$high" --random-source=random
done
for count in 0 1 2 5 20 100; do
    run_case -r -n"$count" -e --random-source=random alpha beta gamma
    run_case -r -n"$count" -i222-233 --random-source=random
done
run_prefix -r -e --random-source=random alpha beta gamma
run_prefix -r -i0-10 --random-source=random
run_large

# GNU getopt stops at the first operand only under POSIXLY_CORRECT.
run_posix input -n2 --random-source=random
run_posix -n2 input --random-source=random
run_posix -e --random-source=random a -n2
run_posix -i1-3 operand -n2

# close_stdout parity for help, version, and data.
compare_full()
{
    local gstatus=0 rstatus=0
    "$gnu_shuf" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    "$rbox" shuf "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        printf 'FAIL shuf /dev/full argv='; printf ' %q' "$@"
        printf ' status=%s/%s\n' "$gstatus" "$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full -e --random-source="$fixture/random" alpha

# Stable randomized combinations, always deterministic and output-bounded.
options=(-e -r -z -er -ez -rz -erz -n0 -n1 -n2 -n8 -i0-9 -i10-20
    -oout --echo --repeat --zero-terminated --head-count=0 --head-count=3
    --input-range=1-8 --output=out --random-source=random --help --version
    --help=x --random-source=missing --unknown -x --)
operands=(input empty missing a b '' - '-e' '--help')
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(-n8 --random-source=random)
    rand_below 5; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 4; operand_count=$REPLY
    for ((i=0; i<operand_count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU shuf complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
