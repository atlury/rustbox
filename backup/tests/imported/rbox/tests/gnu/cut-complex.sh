#!/usr/bin/env bash
# GNU Coreutils 9.11 cut parser, range, streaming, multibyte, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "cut-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_CUT_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-cut.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'alpha:beta:gamma\nplain\n::z\nlast:no-newline' >"$fixture/data"
printf 'a b  c\n  lead mid tail  \n\tfoo\tbar\n' >"$fixture/whitespace"
printf 'one,two,three\nfour,five,six\n' >"$fixture/comma"
printf 'alpha\nbeta\n' >"$fixture/-dash"
: >"$fixture/empty"
printf 'stdin:two:three\nundelimited\n' >"$root/stdin"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=cut RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$root/stdin" "$runner" cut "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cut case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=cut RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$root/stdin" \
        "$runner" cut "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cut POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_input_case()
{
    local input=$1; shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=cut RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$input" "$runner" cut "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cut input case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete option parser: short clusters, long abbreviations, permutation,
# optional/required arguments, conflicts, terminal options, and diagnostics.
run_case
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -b
run_case -c
run_case -d
run_case -f
run_case -F
run_case -O
run_case --bytes
run_case --characters
run_case --delimiter
run_case --fields
run_case --output-delimiter
run_case --whitespace-delimited=bad -f1
run_case --whitespace-delimited=trimmed -f1
run_case --whitespace-delimited trimmed -f1
run_case --comp -b2 data
run_case --byt=2 data
run_case --char=2 data
run_case --fie=2 -d: data
run_case --del=: -f2 data
run_case --no-p -b2 data
run_case --only -f2 -d: data
run_case --out=: -b1,3 data
run_case --white -f2 whitespace
run_case --zero -f2 -d: data
run_case -nszw -b1
run_case -b1 -c1
run_case -f1 -F2
run_case -b1 -d:
run_case -c1 -w
run_case -b1 -s
run_case -f1 -d: -w
run_case data -d: -f2
run_posix_case data -d: -f2
run_posix_case -d: -f2 data
run_case -- -dash
run_case -b1 -- -dash

# Full set-fields grammar, sorting, overlap-only merging, complements, the
# UINTMAX sentinel, malformed tails, and explicit output range separators.
for list in 1 2 9 1- 2- -1 -3 1-3 2-9 1,3 3,1 '1 3' $'1\t3' \
    1-2,3-4 1-3,2-4 4-,2-3 2-,3- 18446744073709551614 \
    18446744073709551614-; do
    run_case -b "$list" -O : data
    run_case -b "$list" --complement data
done
for list in '' 0 0- 0-2 - 1--2 1-2-3 3-2 ',' '1,' '1,,2' x 1x \
    18446744073709551615 18446744073709551616; do
    run_case -b "$list" data
    run_case -f "$list" -d: data
done
run_case -b 1-2,3-4 -O : data
run_case -b 1-2,2-4 -O : data
run_case -c 1-3,5- --output-delimiter=: data
run_case -c 1-3,2,5- --output-delimiter=: data
run_case -c 2,1-3 --output-delimiter=: data

# Byte/character records, unterminated input, empty records, NUL records, and
# -n behavior in the single-byte locale.
for mode in -b -c; do
    run_case "$mode" 1 data
    run_case "$mode" 2-5 data
    run_case "$mode" 999 data
    run_case "$mode" 1,3 -O :: data empty
    run_case "$mode" 1 --complement data
    run_case -z "$mode" 1 data
done
run_case -n -b1 data
run_case -n -c1 data
run_case -z -b1,3 -O : data
run_case -z -c2-4 --complement data

# Fields: empty fields, un-delimited pass-through/suppression, delimiters equal
# to record terminators, empty input/output delimiters, and multiple files.
for list in 1 2 3 4 1- 2- 1,3 3,1 1-2,3 1-2,2-3; do
    run_case -d: -f "$list" data
    run_case -s -d: -f "$list" data
    run_case -d: -f "$list" -O _ data
    run_case -d: -f "$list" --complement data
done
run_case -d, -f1,3 comma
run_case -d, -f2 data comma empty
run_case -d '' -f1,2 -O : data
run_case -d: -f1,2 -O '' data
run_case -d $'\n' -f1 data
run_case -d $'\n' -f2 data
run_case -s -d $'\n' -f1 data
run_case -s -d $'\n' -f2 data
run_case -d $'\n' -f1- -O : data
run_case -z -d '' -f1,2 -O : data
run_case -z -s -d '' -f1 data
run_case -d:: -f1 data

# Block-boundary coverage for the otherwise-empty complement selection. GNU's
# scanner is bounded to IO_BUFSIZE and deliberately drops unterminated tails.
head -c 600000 /dev/zero | tr '\0' x >"$root/no-delimiter"
{ head -c 300000 /dev/zero | tr '\0' x; printf ':tail\n'; } >"$root/late-delimiter"
{ head -c 260000 /dev/zero | tr '\0' x; printf '\nplain\n:field\nend'; } >"$root/mixed-blocks"
run_input_case "$root/no-delimiter" -d: -f1- --complement
run_input_case "$root/late-delimiter" -d: -f1- --complement
run_input_case "$root/mixed-blocks" -d: -f1- --complement

# GNU whitespace field modes, including leading/trailing runs and -F defaults.
for list in 1 2 3 1,2 2,3 1- 4; do
    run_case -w -f "$list" whitespace
    run_case -s -w -f "$list" whitespace
    run_case --whitespace-delimited=trimmed -f "$list" whitespace
    run_case -F "$list" whitespace
done
run_case -F2 -O _ whitespace
run_case -F2 -d, comma

# UTF-8 paths are compared directly because the shared runner deliberately
# fixes LC_ALL=C for its global deterministic contract.
mkdir "$root/gnu-bin" "$root/rbox-bin"
ln -s /opt/gnu/coreutils-9.11/bin/cut "$root/gnu-bin/cut"
ln -s /src/target/release/rbox "$root/rbox-bin/cut"
run_utf8()
{
    local name=$1 input=$2; shift 2
    case_number=$((case_number + 1))
    printf '%s' "$input" | env LC_ALL=C.UTF-8 "$root/gnu-bin/cut" "$@" \
        >"$root/gnu.out" 2>"$root/gnu.err"; local gs=$?
    printf '%s' "$input" | env LC_ALL=C.UTF-8 _RBOX_TEST_NATIVE_COREUTILS=cut \
        "$root/rbox-bin/cut" "$@" >"$root/rbox.out" 2>"$root/rbox.err"; local rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"; then pass=$((pass + 1))
    else
        echo "FAIL cut UTF-8 $name GNU=$gs Rbox=$rs"; od -An -tx1 "$root/gnu.out"
        od -An -tx1 "$root/rbox.out"; fail=$((fail + 1))
    fi
}
run_utf8 c1 $'éx\n' -c1
run_utf8 c2 $'éx\n' -c2
run_utf8 c-ranges $'éa€b\n' -c1,3 -O :
run_utf8 byte-n1 $'éx\n' -b1 -n
run_utf8 byte-n2 $'éx\n' -b2 -n
run_utf8 byte-n12 $'éx\n' -b1-2 -n
run_utf8 byte-n13 $'éx\n' -b1,3 -n
run_utf8 euro-n2 $'€x\n' -b2 -n
run_utf8 euro-n3 $'€x\n' -b3 -n
run_utf8 delimiter $'aébé c\n' -d é -f2
run_utf8 delimiter-ranges $'aébé c\n' -d é -f1,3
run_utf8 emspace $'a b c\n' -w -f2,3
run_utf8 nbsp $'a b c\n' -w -f1,2
run_utf8 trim $'  a b  \n' --whitespace-delimited=trimmed -f1,2
run_utf8 zero $'é:a:€\0x:y:z\0' -z -d: -f1,3

# Seeded random flag combinations. Every short/long flag and argument family
# appears in these pools; valid and invalid combinations are equally useful.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
modes=(-b1 -b2- -b1,3 -c1 -c2-4 -f1 -f2- -f1,3 -F1 -F2-)
extras=(-n -s -w -z --complement -d: -d, -O: -O '' --no-partial
    --only-delimited --whitespace-delimited --whitespace-delimited=trimmed
    --zero-terminated --output-delimiter=:: --delimiter=: --complement
    --bytes=2 --characters=2 --fields=2 --help --version --help=x
    --version=x --unknown -x --)
operands=(data whitespace comma empty missing dir - -dash)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below "${#modes[@]}"; argv+=("${modes[$REPLY]}")
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do
        rand_below "${#extras[@]}"; argv+=("${extras[$REPLY]}")
    done
    rand_below 4; operand_count=$REPLY
    for ((i=0; i<operand_count; i++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    rand_below 5
    if ((REPLY == 0)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

echo "GNU cut complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
