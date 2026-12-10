#!/usr/bin/env bash
# GNU Coreutils 9.11 csplit parser, regex, effect, cleanup, and fuzz comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "csplit-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_CSPLIT_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-csplit.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf '1\n2\n3\n4\n5\n6\n' >"$fixture/seq"
printf 'a\na\nYY\n\nXX\nb\nb\nYY\n\nXX\nc\nYY\n\nXX\nd\nd\nd\n' >"$fixture/groups"
printf 'a\n\n\nb\n' >"$fixture/twoempty"
printf 'a\n\nb\n\n' >"$fixture/endempty"
printf 'alpha\nbeta' >"$fixture/nofinal"
printf 'zero\nabab\naa\nword 123\nbbb\n' >"$fixture/bre"
printf 'dash\nline\n' >"$fixture/-dash"
: >"$fixture/empty"
seq 1000 >"$fixture/thousand"
printf '1\n2\n' >"$root/stdin"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=csplit RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" csplit "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL csplit case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=csplit RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" csplit "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else
        printf 'FAIL csplit POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_stdin_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=csplit RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$root/stdin" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" csplit "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else
        printf 'FAIL csplit stdin case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Parser, GNU permutation/POSIX stopping, abbreviations, and diagnostics.
run_case
run_case seq
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown seq 2
run_case -x seq 2
run_case -ksqz seq 2
run_case --s seq 2
run_case --su seq 2
run_case --q seq 2
run_case --k seq 2
run_case --e seq 2
run_case --di=3 seq 2
run_case --p=pre seq 2
run_case --suffix-f=%02d seq 2
run_case --suppress-matched=x seq 2
run_case --quiet=x seq 2
run_case --elide-empty-files=x seq 2
run_case --digits
run_case --digits=
run_case --digits=-1 seq 2
run_case --digits=2147483648 seq 2
run_case -n0 seq 2
run_case -n-1 seq 2
run_case -n
run_case -f
run_case -b
run_case --prefix
run_case --suffix-format
run_case seq 2 --silent
run_posix_case seq 2 --silent
run_posix_case --silent seq 2
run_case -- -dash 1
run_stdin_case - 1

# Integer patterns, absolute numbering, repeats, range errors, and cleanup.
run_case seq 1
run_case seq 1 1
run_case seq 2 4 6
run_case seq 0
run_case seq +1
run_case seq 01
run_case seq -1
run_case seq 1x
run_case seq 18446744073709551616
run_case seq 4 2
run_case seq 2 2
run_case empty 1
run_case dir 1
run_case missing 1
run_case -k empty 1
run_case -z seq 1 2
run_case --suppress-matched seq 2 4 6
run_case --suppress-matched -z seq 2 4 6
run_case seq 2 '{2}'
run_case seq 2 '{*}'
run_case seq 2 '{'
run_case seq 2 '{}'
run_case seq 2 '{x}'
run_case seq 2 '{18446744073709551616}'
run_case seq '{*}'

# BRE matching, offsets, ignored regions, repeat-forever termination, and
# consecutive/terminal matched lines from the original GNU regressions.
run_case seq '/3/'
run_case seq '/3/+1'
run_case seq '/3/-1'
run_case seq '/9/'
run_case seq '/3/' '{2}'
run_case seq '/3/' '{*}'
run_case seq '%3%' '{*}'
run_case seq '/3/x'
run_case seq '/3/+'
run_case seq '/3/-'
run_case seq '/3'
run_case seq '/[/'
run_case -q groups '/^$/' '{*}'
run_case --suppress-matched -q groups '/^$/' '{*}'
run_case --suppress-matched -q groups '/^$/1' '{*}'
run_case --suppress-matched -q groups '/^$/-1' '{*}'
run_case --suppress-matched -q groups '/^$/' '{2}'
run_case -q twoempty '/^$/' '{*}'
run_case --suppress-match -q twoempty '/^$/' '{*}'
run_case --suppress-match -zq twoempty '/^$/' '{*}'
run_case -q endempty '/^$/' '{*}'
run_case --suppress-match -q endempty '/^$/' '{*}'
run_case --suppress-match -zq endempty '/^$/' '{*}'
run_case -q thousand '/./' '{*}'
run_case -q bre '/\(ab\)\1/'
run_case -q bre '/[[:digit:]]/'
run_case -q bre '/\<word\>/'
run_case -q bre '/a\+/'
run_case -q bre '/a\?/'
run_case -q bre '/a\|zero/'
run_case -q bre '/b\{3\}/'

# Prefix/digit naming and every accepted/rejected suffix conversion family.
run_case -f pre seq 2
run_case -n 4 seq 2
run_case -n0 seq 2
for format in '%d' '%i' '%u' '%o' '%x' '%X' '%02d' '%02.3d' '%.0d' \
    '%#x' '%#o' '%%-%02d-%%' '%0#6.3x' '%#d' "%\x27d" "%\x27x" \
    '%+d' '% d' '%' abc '%d%d' '%s' '%lld'; do
    run_case -b "$format" seq 2
done

# Stable randomized argv includes every short/long flag, argument-bearing
# spelling, malformed value, repeat form, and operand-position boundary.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
options=(-k -s -q -z -ksqz -n0 -n2 -n4 -fpre -b%02d -b%#x
    --keep-files --silent --quiet --elide-empty-files --suppress-matched
    --digits=0 --digits=2 --digits=4 --digits=-1 --digits=x
    --prefix= --prefix=pre --suffix-format=%02d --suffix-format=%#x
    --suffix-format=%d%d --help --version --help=x --version=x --unknown -x --)
files=(seq groups twoempty endempty nofinal bre empty dir missing -dash)
patterns=(1 2 3 4 +1 01 0 -1 x '/1/' '/3/' '/^$/' '/3/+1' '/3/-1'
    '/9/' '%3%' '%^$%' '/\(ab\)\1/' '/\<word\>/' '/3' '/[/' '{*}')
repeats=('{0}' '{1}' '{2}' '{*}' '{' '{}' '{x}')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; option_count=$REPLY
    for ((i=0;i<option_count;i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#files[@]}"; file=${files[$REPLY]}
    rand_below "${#patterns[@]}"; pattern=${patterns[$REPLY]}
    rand_below 4
    case $REPLY in
        0) argv+=("$file" "$pattern") ;;
        1) argv=("$file" "${argv[@]}" "$pattern") ;;
        2) argv+=("$file" "$pattern"); rand_below "${#repeats[@]}"; argv+=("${repeats[$REPLY]}") ;;
        3) argv+=("$file") ;;
    esac
    rand_below 4
    if ((REPLY==0)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

echo "GNU csplit complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
