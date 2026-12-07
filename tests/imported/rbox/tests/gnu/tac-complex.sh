#!/usr/bin/env bash
# GNU Coreutils 9.11 tac parser, separator, regex, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_TAC_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-tac.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf 'alpha\nbeta\n\ngamma\nlast' >"$fixture/a"
printf 'one\ntwo\nthree\n' >"$fixture/b"
printf 'a:b::c:' >"$fixture/colon"
printf '1._2.__3.___4._' >"$fixture/regex"
printf 'a\0b\0\0c\0last' >"$fixture/nul"
: >"$fixture/empty"
dd if=/dev/zero bs=20000 count=1 2>/dev/null | tr '\0' x >"$fixture/long"
{
    dd if=/dev/zero bs=8191 count=1 2>/dev/null | tr '\0' x
    printf '\n'
    dd if=/dev/zero bs=8192 count=1 2>/dev/null | tr '\0' y
    printf '\nz'
} >"$fixture/block-boundary"
{
    dd if=/dev/zero bs=8191 count=1 2>/dev/null | tr '\0' x
    printf '._tail.__end'
} >"$fixture/regex-boundary"
dd if=/dev/zero bs=131073 count=1 2>/dev/null | tr '\0' q >"$fixture/huge-record"
{
    dd if=/dev/zero bs=8190 count=1 2>/dev/null | tr '\0' x
    printf 'ABCDEF'
    dd if=/dev/zero bs=8188 count=1 2>/dev/null | tr '\0' y
} >"$fixture/literal-boundary"
long_separator=$(dd if=/dev/zero bs=5000 count=1 2>/dev/null | tr '\0' S)
printf 'left%smiddle%sright' "$long_separator" "$long_separator" >"$fixture/long-separator"
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=tac RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a" \
        RBOX_GNU_RBOX="${RBOX_GNU_RBOX:-$repo_root/target/tac-focused/release/rbox}" \
        "$runner" tac "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL tac case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=tac RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_RBOX="${RBOX_GNU_RBOX:-$repo_root/target/tac-focused/release/rbox}" \
        RBOX_GNU_STDIN="$fixture/a" "$runner" tac "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL tac POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
}
run_pipe()
{
    case_number=$((case_number + 1))
    local gnu=/opt/gnu/coreutils-9.11/bin/tac
    local rbox=${RBOX_GNU_RBOX:-$repo_root/target/tac-focused/release/rbox}
    local gnu_status=0 rbox_status=0
    cat "$fixture/a" | env -i LC_ALL=C TZ=UTC0 TMPDIR="${RBOX_TAC_PIPE_TMPDIR:-/tmp}" \
        "$gnu" "$@" >"$root/gnu.pipe.out" 2>"$root/gnu.pipe.err" || gnu_status=$?
    cat "$fixture/a" | env -i LC_ALL=C TZ=UTC0 TMPDIR="${RBOX_TAC_PIPE_TMPDIR:-/tmp}" \
        _RBOX_TEST_NATIVE_COREUTILS=tac "$rbox" tac "$@" \
        >"$root/rbox.pipe.out" 2>"$root/rbox.pipe.err" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$root/gnu.pipe.out" "$root/rbox.pipe.out" \
        && cmp -s "$root/gnu.pipe.err" "$root/rbox.pipe.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL tac pipe case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'
        printf 'status GNU=%d Rbox=%d\n' "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.pipe.out" "$root/rbox.pipe.out" | sed -n '1,120p' || true
        diff -u "$root/gnu.pipe.err" "$root/rbox.pipe.err" | sed -n '1,120p' || true
        fail=$((fail + 1))
    fi
}

# Complete option grammar, abbreviations, clusters, permutation, and errors.
run_case --help
run_case --version
run_case --ver
run_case --bef a
run_case --reg -s '^' a
run_case --sep=: colon
run_case -b a
run_case -r -s '^' a
run_case -s: colon
run_case -s : colon
run_case -brs: colon
run_case a -b
run_case a -s: b
run_case -- a
run_case -- -b
run_case --help=x
run_case --version=x
run_case --before=x
run_case --regex=x
run_case --separator
run_case -s
run_case -x
run_case -bx
run_case --unknown

# Default record boundaries, empty/trailing records, multiple files and stdin.
run_case
run_case a
run_case empty
run_case long
run_case block-boundary
run_case huge-record
run_case a b
run_case missing a
run_case a missing b
run_case -
run_case - -
run_case a - b
run_case dir

# Literal separators of varied lengths, empty-as-NUL, before ownership.
for separator in ':' '::' 'a' 'alpha' $'\n' $'\n\n' 'not-there'; do
    run_case -s "$separator" colon
    run_case -b -s "$separator" colon
done
run_case -s '' nul
run_case -b -s '' nul
run_case -s '' empty
run_case -s '' a
run_case -s ':' a colon b
run_case -b -s ':' a colon b
run_case -s 'ABCDEF' literal-boundary
run_case -b -s 'ABCDEF' literal-boundary
run_case -s "$long_separator" long-separator
run_case -b -s "$long_separator" long-separator

# GNU newline-aware regex separators, zero-length anchors, and diagnostics.
for pattern in '\._+' '[0-9]+' '^' '$' '^$' 'a|b' '.*' '.+' 'not-there'; do
    run_case -r -s "$pattern" regex
    run_case -b -r -s "$pattern" regex
done
run_case -r -s '\._+' regex
run_case -br -s '\._+' regex
run_case -r -s '^' a
run_case -r -s '$' a
run_case -r -s '^$' a
run_case -r -s '' a
run_case -r -s '[' a
run_case -r -s '(' a
run_case -r -s 'a{' a
run_case -r -s '\._+' regex-boundary
run_case -b -r -s '\._+' regex-boundary
run_case -r -s '.' nul
run_case -b -r -s '.' nul
run_case -r -s '[^x]+' nul
run_case -r -s $'.\\|\n' nul
run_case -r -s '1^2' regex
run_case -r -s 'a$b' regex
run_case -r -s 'c\^b' regex
run_case -r -s 'c\$b' regex
run_case -r -s '^a\|^b' a
run_case -r -s 'a$\|b$' a

# Force the non-seekable copy-to-temp state, including tmpdir.c's fallback
# from a nonexistent TMPDIR.  Redirection alone is seekable and cannot prove it.
run_pipe
run_pipe -b
run_pipe -r -s '^'
RBOX_TAC_PIPE_TMPDIR="$root/no/such/directory" run_pipe

# GNU getopt stops at the first operand only with POSIXLY_CORRECT.
run_posix a -b
run_posix -b a -r
run_posix a -s: colon
run_posix -s: a -b

# Stable randomized argument grammar.
options=(-b -r -br -rb -s: -s:: -s'' -s '^' -s '$' -s '\._+'
    --before --regex --separator=: --separator= --help --version --help=x
    --before=x --unknown -x --)
operands=(a b colon regex nul empty long missing dir - '-b' '--help' '')
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 6; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; operand_count=$REPLY
    for ((i=0; i<operand_count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case "${argv[@]}"
done
echo "GNU tac complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
