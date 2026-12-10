#!/usr/bin/env bash
# GNU Coreutils 9.11 uniq parser, grouping, byte-stream, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -c /dev/full && -c /dev/zero ]] || {
    echo "uniq-complex: /dev/full and /dev/zero must be character devices" >&2
    exit 2
}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=$repo_root/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=/opt/gnu/coreutils-9.11/bin/uniq
iterations=${RBOX_GNU_UNIQ_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-uniq.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture" "$root/fixture/dir"
printf 'a\na\nb\nc\nc\nlast' >"$root/fixture/input"
cp "$root/fixture/input" "$root/fixture/same"
printf 'x x\ny x\ny y\n' >"$root/fixture/space file"
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1))
    local status=0
    local -a environment=(RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=uniq
        RBOX_GNU_STDIN="${case_input:-/dev/null}"
        RBOX_GNU_ALLOW_HOST_MUTATING=1
        RBOX_GNU_FIXTURE="${case_fixture:-$root/fixture}"
        RBOX_GNU_COMPARE_TREE="${case_tree:-1}")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    [[ ${case_posix2+x} == x ]] && environment+=(RBOX_GNU_POSIX2_VERSION="$case_posix2")
    if env "${environment[@]}" "$runner" uniq "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        status=$?
        printf 'FAIL uniq case=%d status=%d argv=' "$case_number" "$status"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,420p' "$root/result"
        if [[ -n ${case_input:-} && -f ${case_input:-} ]]; then
            echo 'INPUT bytes:'
            od -An -tx1 "$case_input" | sed -n '1,24p'
        fi
        fail=$((fail + 1))
    fi
    unset case_input case_fixture case_tree case_posix case_posix2
}

input_case()
{
    local label=$1 data=$2
    shift 2
    printf '%b' "$data" >"$root/input-$case_number-$label"
    case_input="$root/input-$case_number-$label"
    run_case "$@"
}

# Complete option grammar: aliases, unique abbreviations, clusters, required
# and optional arguments, permutation, POSIX stopping, and legacy syntax.
run_case --help
run_case --hel
run_case --he
run_case --h
run_case --version
run_case --vers
run_case --ver
run_case --v
run_case --count
run_case --c
run_case --cou
run_case --repeated
run_case --rep
run_case --r
run_case --all-repeated
run_case --all-repeated=none
run_case --all-repeated=n
run_case --all-repeated=prepend
run_case --all-repeated=p
run_case --all-repeated=separate
run_case --all-repeated=s
run_case --all-repeated=bad
run_case --group
run_case --group=prepend
run_case --group=p
run_case --group=append
run_case --group=a
run_case --group=separate
run_case --group=s
run_case --group=both
run_case --group=b
run_case --group=bad
run_case --ignore-case
run_case --ignore
run_case --i
run_case --unique
run_case --uni
run_case --u
run_case --zero-terminated
run_case --zero
run_case --z
run_case --skip-fields=1
run_case --skip-fields 1
run_case --skip-f=1
run_case --skip-fields
run_case --skip-chars=1
run_case --skip-chars 1
run_case --skip-c=1
run_case --skip-chars
run_case --check-chars=1
run_case --check-chars 1
run_case --check=1
run_case --check-chars
run_case --count=x
run_case --help=x
run_case --version=x
run_case --unknown
run_case ---help
run_case -c
run_case -d
run_case -D
run_case -i
run_case -u
run_case -z
run_case -cdi
run_case -Dz
run_case -du
run_case -f
run_case -f0
run_case -f 1
run_case -f +1
run_case -f ' 1'
run_case -s $'\t1'
run_case -w '1 '
run_case -f -1
run_case -f x
run_case -s
run_case -s0
run_case -s 1
run_case -s +1
run_case -s -1
run_case -w
run_case -w0
run_case -w 1
run_case -w +1
run_case -w -1
run_case -x
run_case -1
run_case -12
run_case -1c2
run_case -f3 -12
run_case -12 -f3
run_case +0
run_case +1
run_case +99999999999999999999999999
run_case +x
case_posix2=200112 run_case +1
case_posix2=200808 run_case +1
case_posix2=200809 run_case +1
case_posix2=garbage run_case +1
case_posix2='' run_case +1
run_case --
run_case -- -d
run_case missing
run_case missing -d
case_posix=1 run_case missing -d
case_posix=1 run_case -d missing
run_case missing other third
run_case -D -c
run_case -c -D
run_case --group -c
run_case -c --group
run_case --group -d
run_case --group -D
run_case --group -u

# Adjacent-group selection, counts, field/character keys, unterminated input,
# NUL records, embedded NULs, high bytes, blanks, and option interactions.
input_case empty ''
input_case one 'a\n'
input_case one-eof 'a'
input_case pair 'a\na\n'
input_case pair-eof 'a\na'
input_case distinct 'a\nb\nc\n'
input_case separated 'a\nb\na\n'
input_case groups 'a\na\nb\nc\nc\nc\nd\n'
input_case count 'a\na\nb\nc\nc\nc\nd\n' -c
input_case duplicate 'a\na\nb\nc\nc\nc\nd\n' -d
input_case unique 'a\na\nb\nc\nc\nc\nd\n' -u
input_case suppress 'a\na\nb\nc\nc\nc\nd\n' -du
input_case all-duplicate 'a\na\nb\nc\nc\nc\nd\n' -D
input_case all-duplicate-z 'a\na\nb\nc\nc\nc\nd\n' -Dz
input_case all-none 'a\na\nb\nc\nc\nc\nd\n' --all-repeated=none
input_case all-prepend 'a\na\nb\nc\nc\nc\nd\n' --all-repeated=prepend
input_case all-separate 'a\na\nb\nc\nc\nc\nd\n' --all-repeated=separate
input_case group-default 'a\na\nb\nc\nc\nc\nd\n' --group
input_case group-prepend 'a\na\nb\nc\nc\nc\nd\n' --group=prepend
input_case group-append 'a\na\nb\nc\nc\nc\nd\n' --group=append
input_case group-separate 'a\na\nb\nc\nc\nc\nd\n' --group=separate
input_case group-both 'a\na\nb\nc\nc\nc\nd\n' --group=both
input_case group-one 'a\na\n' --group=both
input_case ignore 'A\na\nB\nb\nc\n' -i
input_case ignore-count 'A\na\nB\nb\nc\n' -ci
input_case fields 'a one\nb one\nb two\nc two\n' -f1
input_case fields-two 'a x one\nb y one\nc y two\n' -f2
input_case fields-tabs $'a\tone\nb one\nb\ttwo\n' -f1
input_case chars 'a-one\nb-one\nb-two\nc-two\n' -s2
input_case field-chars 'a x-one\nb y-one\nc y-two\n' -f1 -s2
input_case width-zero 'a\nb\nc\n' -w0
input_case width-one 'aa\nab\nba\nbb\n' -w1
input_case width-two 'aaa\naab\naba\nabb\n' -w2
input_case legacy-field 'a one\nb one\nb two\n' -1
input_case legacy-field-two 'a x one\nb y one\nc y two\n' -2
input_case legacy-char 'aaa\nbaa\nbab\n' +1
input_case nul-records $'a\0a\0b\0b\0last' -z
input_case nul-count $'a\0a\0b\0b\0last' -zc
input_case nul-group $'a\0a\0b\0b\0last' -z --group=both
input_case newline-data $'a\na\n\0a\na\n\0' -z
input_case embedded-nul $'a\0x\na\0x\na\0y\n'
input_case high-bytes $'\377x\n\377x\n\200y\n\200z\n'
input_case blanks $'  a x\n\ta x\n b x\n' -f1
input_case backspace $'a\ba\na\ba\na\bb\n'
input_case carriage $'a\ra\na\ra\na\rb\n'

# Input/output operands, output-is-input safety, open/read errors, and option
# permutation.  Fixture trees compare output bytes and metadata effects.
case_fixture="$root/fixture" run_case input
case_fixture="$root/fixture" run_case input output
case_fixture="$root/fixture" case_tree=1 run_case input output
case_fixture="$root/fixture" case_tree=1 run_case same same
case_fixture="$root/fixture" run_case 'space file'
case_fixture="$root/fixture" run_case -f1 'space file'
case_fixture="$root/fixture" run_case input output extra
case_fixture="$root/fixture" run_case missing
case_fixture="$root/fixture" run_case dir
case_fixture="$root/fixture" run_case input dir
case_fixture="$root/fixture" run_case input /dev/full
case_fixture="$root/fixture" run_case input -d
case_fixture="$root/fixture" case_posix=1 run_case input -d

for option in --help --version; do
    case_number=$((case_number + 1))
    gnu_status=0 rbox_status=0
    "$gnu" "$option" >/dev/full 2>"$root/gnu-option-write.err" || gnu_status=$?
    _RBOX_TEST_NATIVE_COREUTILS=uniq "$rbox" uniq "$option" \
        >/dev/full 2>"$root/rbox-option-write.err" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] &&
       cmp -s "$root/gnu-option-write.err" "$root/rbox-option-write.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL uniq $option write-error statuses=$gnu_status/$rbox_status"
        diff -u "$root/gnu-option-write.err" "$root/rbox-option-write.err" || true
    fi
done

# Cross the internal read-buffer boundary and keep a very large duplicate run
# bounded to the current record/state, as in GNU's two-line-buffer algorithm.
dd if=/dev/zero bs=131073 count=1 2>/dev/null | tr '\0' x >"$root/long-line"
{ cat "$root/long-line"; printf '\n'; cat "$root/long-line"; } >"$root/long-input"
case_input="$root/long-input" run_case -c
for ((index=0; index<20000; index++)); do printf 'same\n'; done >"$root/long-group"
case_input="$root/long-group" run_case -c

# Stable randomized mixtures cover every flag family and arbitrary C-locale
# byte records, including NUL, invalid high bytes, CR, tabs, and missing EOF.
options=(-c -d -D -i -u -z -cd -du -Di -Dz -f -f0 -f1 -f2
    -s -s0 -s1 -s2 -w -w0 -w1 -w3 -1 -2 -12 +0 +1 +2
    --count --cou --repeated --rep --all-repeated
    --all-repeated=none --all-repeated=prepend --all-repeated=separate
    --all-repeated=bad --group --group=prepend --group=append
    --group=separate --group=both --group=bad --ignore-case --ign
    --unique --uni --skip-fields=0 --skip-fields=1 --skip-fields
    --skip-chars=0 --skip-chars=1 --skip-chars --check-chars=0
    --check-chars=1 --check-chars --zero-terminated --zero
    --help --version --help=x --count=x --unknown -x --)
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
            0|1) printf ' ' ;;
            2) printf '\t' ;;
            3|4) printf '\n' ;;
            5) printf '\0' ;;
            6) printf '\b' ;;
            7) printf '\r' ;;
            8) printf '\377' ;;
            9) printf '\200' ;;
            10) printf 'A' ;;
            11) printf 'a' ;;
            12) printf 'x' ;;
            13) printf '7' ;;
            14) printf '.' ;;
            15) printf '-' ;;
        esac
    done >"$root/fuzz-input"
    argv=()
    rand_below 9; option_count=$REPLY
    for ((index=0; index<option_count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    rand_below 5
    ((REPLY == 0)) && case_posix=1
    case_input="$root/fuzz-input" run_case "${argv[@]}"
done

deterministic=$((pass + fail - iterations))
echo "GNU uniq complex: $pass pass, $fail fail, deterministic=$deterministic, seed=$seed, fuzz=$iterations"
((fail == 0))
