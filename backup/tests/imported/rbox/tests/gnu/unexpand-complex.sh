#!/usr/bin/env bash
# GNU Coreutils 9.11 unexpand parser, tab-stop, stream, byte, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -c /dev/full && -c /dev/zero ]] || {
    echo "unexpand-complex: /dev/full and /dev/zero must be character devices" >&2
    exit 2
}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/unexpand
iterations=${RBOX_GNU_UNEXPAND_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-unexpand.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture" "$root/fixture/dir"
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1))
    local status=0
    if [[ ${case_posix:-0} == 1 ]]; then
        RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=unexpand RBOX_GNU_POSIXLY_CORRECT=1 \
            RBOX_GNU_STDIN="${case_input:-/dev/null}" \
            RBOX_GNU_FIXTURE="${case_fixture:-}" \
            "$runner" unexpand "$@" >"$root/result" 2>&1 || status=$?
    else
        RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=unexpand RBOX_GNU_STDIN="${case_input:-/dev/null}" \
            RBOX_GNU_FIXTURE="${case_fixture:-}" \
            "$runner" unexpand "$@" >"$root/result" 2>&1 || status=$?
    fi
    if ((status == 0)); then
        pass=$((pass + 1))
    else
        printf 'FAIL unexpand case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,420p' "$root/result"
        if [[ -n ${case_input:-} && -f ${case_input:-} ]]; then
            echo 'INPUT bytes:'
            od -An -tx1 "$case_input" | sed -n '1,24p'
        fi
        fail=$((fail + 1))
    fi
    unset case_input case_fixture case_posix
}

input_case()
{
    local label=$1 data=$2
    shift 2
    printf '%b' "$data" >"$root/input-$case_number-$label"
    case_input="$root/input-$case_number-$label"
    run_case "$@"
}

# Complete GNU option grammar, long abbreviations, legacy numeric syntax,
# permutation, POSIX stopping, unsupported options, and exact diagnostics.
run_case --help
run_case --hel
run_case --he
run_case --h
run_case --version
run_case --vers
run_case --ver
run_case --v
run_case -a
run_case -aa
run_case --all
run_case --al
run_case --a
run_case --first-only
run_case --first
run_case --f
run_case -f
run_case -x
run_case --unknown
run_case ---help
run_case --help=x
run_case --version=x
run_case --all=x
run_case --first-only=x
run_case -t
run_case --tabs
run_case -t8
run_case -t 8
run_case --tabs=8
run_case --tabs 8
run_case --tab=8
run_case -3
run_case -3,9
run_case -3 -9
run_case -3, -9
run_case -,3,,9,
run_case -a3,9
run_case -3a9
run_case -3t4
run_case -0
run_case -t0
run_case -t 4,3
run_case -t 3,3
run_case -t ''
run_case -t ',,, '
run_case -t ' 3  6, 9 '
run_case -t 3,/9
run_case -t 3,+6
run_case -t /9
run_case -t +6
run_case -t 3,+6,/9
run_case -t 3,/6,+9
run_case -t 3,/6,/9
run_case -t 3,+6,+9
run_case -t 3/6
run_case -t 3+6
run_case -t 3x
run_case -t 9223372036854775808
run_case -9223372036854775808
run_case -t 9223372036854775807
run_case -9223372036854775807
run_case -a --first-only
run_case --first-only -a
run_case -t3 --first-only -a
run_case --first-only -t3
run_case --
run_case -
run_case missing
run_case missing -a
case_posix=1 run_case missing -a
case_posix=1 run_case -a missing
run_case -- -a
run_case missing also-missing

# Default, all-line, first-only, explicit, repeated, extended, and incremental
# tab-stop behavior over boundaries, tabs, backspaces, binary bytes, and EOF.
input_case empty ''
input_case leading-1 ' x\n'
input_case leading-7 '       x\n'
input_case leading-8 '        x\n'
input_case leading-9 '         x\n'
input_case internal-default 'x       y\n'
input_case internal-all 'x       y\n' -a
input_case internal-first 'x       y\n' -a --first-only
input_case trailing-one 'a \n' -a -t1
input_case trailing-two 'a  \n' -a -t1
input_case eof-one 'a ' -a -t1
input_case eof-two 'a  ' -a -t1
input_case tabs-only $'\t\t\tx\n' -a
input_case mixed-tabs $'1234567   \t1\n' -a
input_case one-before $'1234567 1\n' -a
input_case two-before $'1234567  1\n' -a
input_case explicit-end $'0 2 4 6\t8\n' -t 3,4
input_case explicit-spaces '    4\n' -t 3,4
input_case explicit-internal '01  4\n' -t 3,4
input_case extend $'\t      ' -t 3,/9
input_case increment $'\t      ' -t 3,+6
input_case extend-long '                     x\n' -t 3,/9
input_case increment-long '                     x\n' -t 3,+6
input_case tab-one $' \t\t .\n' -t 1,2
input_case tab-last $'x\t\t .\n' -t 1,2
input_case tab-positions $'x\t \t y\n' -t 8,9
input_case backspace-1 $'aa\b  c\n' -a -t4
input_case backspace-2 $'aa\b   c\n' -a -t4
input_case backspace-zero $'\b \t\n' -t1,2
input_case carriage $'abc\r     x\n' -a
printf 'a\0      b\n' >"$root/nul-input"
case_input="$root/nul-input" run_case -a
input_case high-bytes $'\377       x\n\200      y\n' -a
input_case utf8-c $'é      x\n中     y\n' -a
input_case no-final-newline '        x'
input_case multiple-lines '        a\nx       b\n                c\n' -a
input_case legacy-all 'a  b     c' -a -3,9
input_case legacy-first '   a   b' -3

# Preserve conversion state across file boundaries exactly as GNU next_file.
printf '1234   ' >"$root/fixture/first"
printf ' x\n        y\n' >"$root/fixture/second"
printf '        z' >"$root/fixture/space file"
case_fixture="$root/fixture" run_case -a first second
case_fixture="$root/fixture" run_case first second
case_fixture="$root/fixture" run_case -a first missing second
case_fixture="$root/fixture" run_case -a dir second
case_fixture="$root/fixture" run_case -a 'space file'
case_fixture="$root/fixture" run_case -- 'space file'
case_fixture="$root/fixture" case_posix=1 run_case first -a second

# Buffer boundaries and bounded-memory streaming paths.
for ((index=0; index<131073; index++)); do printf ' '; done >"$root/long-spaces"
printf 'x\n' >>"$root/long-spaces"
case_input="$root/long-spaces" run_case -a
for ((index=0; index<131073; index++)); do printf '\0'; done >"$root/long-binary"
case_input="$root/long-binary" run_case -a

# close_stdout must report rejected output bytes identically.
case_number=$((case_number + 1))
printf '        x\n' >"$root/write-input"
gnu_status=0 rbox_status=0
"$gnu" -a <"$root/write-input" >/dev/full 2>"$root/gnu-write.err" || gnu_status=$?
_RBOX_TEST_NATIVE_COREUTILS=unexpand "$rbox" unexpand -a <"$root/write-input" \
    >/dev/full 2>"$root/rbox-write.err" || rbox_status=$?
if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu-write.err" "$root/rbox-write.err"; then
    pass=$((pass + 1))
else
    echo "FAIL unexpand write-error statuses=$gnu_status/$rbox_status"
    diff -u "$root/gnu-write.err" "$root/rbox-write.err" || true
    fail=$((fail + 1))
fi

for option in --help --version; do
    case_number=$((case_number + 1))
    gnu_status=0 rbox_status=0
    "$gnu" "$option" >/dev/full 2>"$root/gnu-option-write.err" || gnu_status=$?
    _RBOX_TEST_NATIVE_COREUTILS=unexpand "$rbox" unexpand "$option" \
        >/dev/full 2>"$root/rbox-option-write.err" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] &&
       cmp -s "$root/gnu-option-write.err" "$root/rbox-option-write.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL unexpand $option write-error statuses=$gnu_status/$rbox_status"
        diff -u "$root/gnu-option-write.err" "$root/rbox-option-write.err" || true
    fi
done

# Stable randomized mixtures cover every flag family and arbitrary C-locale
# byte streams, including NUL, invalid high bytes, backspace, CR, and tabs.
options=(-a -aa --all --al --first-only --first -f -x -t -t1 -t2 -t3
    -t8 -t3,4 -t1,2 -t3,/9 -t3,+6 --tabs=1 --tabs=3,6,9
    --tabs=3,/9 --tabs=3,+6 -3 -4,9 -11 -a3,9 -0 -t0
    -t4,3 -t3,3 -t3x --help --version --help=x --unknown --)
operands=(- input missing 'space file')
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    : >"$root/fuzz-input"
    rand_below 513; byte_count=$REPLY
    for ((index=0; index<byte_count; index++)); do
        rand_below 16
        case $REPLY in
            0|1|2|3|4) printf ' ' ;;
            5|6) printf '\t' ;;
            7) printf '\n' ;;
            8) printf '\b' ;;
            9) printf '\r' ;;
            10) printf '\0' ;;
            11) printf '\377' ;;
            12) printf '\200' ;;
            13) printf 'x' ;;
            14) printf '7' ;;
            15) printf '.' ;;
        esac
    done >"$root/fuzz-input"
    argv=()
    rand_below 7; option_count=$REPLY
    for ((index=0; index<option_count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    rand_below 5
    if ((REPLY == 0)); then
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    fi
    rand_below 5
    ((REPLY == 0)) && case_posix=1
    case_input="$root/fuzz-input" case_fixture="$root/fixture" run_case "${argv[@]}"
done

echo "GNU unexpand complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
