#!/usr/bin/env bash
# GNU Coreutils 9.11 cat parser, byte-stream, descriptor, and effect suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/cat
iterations=${RBOX_GNU_CAT_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
command -v perl >/dev/null 2>&1 || exit 2

root=$(mktemp -d /tmp/rbox-gnu-cat.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf 'alpha\n\n\n\tbeta\r\ngamma\n' >"$fixture/a"
printf 'delta\n' >"$fixture/b"
printf 'without newline' >"$fixture/nonl"
printf '\n\n\n' >"$fixture/blanks"
printf 'x\r' >"$fixture/cr"
printf '\n\nY\r\n' >"$fixture/nl"
printf 'dash\n' >"$fixture/-dash"
printf 'space\n' >"$fixture/space name"
: >"$fixture/empty"
perl -e 'print pack "C*", 0..255' >"$fixture/bytes"
perl -e 'print "x" x 4095, "\r"' >"$fixture/block-cr"
for size in 4095 4096 4097 8191 8192 8193; do
    perl -e 'print "q" x $ARGV[0]' "$size" >"$fixture/p$size"
done
printf 'stdin\n\n\n\tend\r\n' >"$root/text"
perl -e 'print pack "C*", reverse 0..255' >"$root/binary"
: >"$root/eof"

pass=0 fail=0 case_number=0
run_case()
{
    local input=$1 posix=$2
    shift 2
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=cat
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$root/$input")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" cat "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cat case=%d input=%s posix=%s argv=' "$case_number" "$input" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete parser and diagnostic surface.
run_case eof 0 --help
run_case eof 0 --version
run_case eof 0 --help=x
run_case eof 0 --version=x
run_case eof 0 --unknown
run_case eof 0 -x
run_case eof 0 -AbenstuvET a
run_case eof 0 --show
run_case eof 0 --show-
run_case eof 0 --num
run_case eof 0 --number=x a
run_case eof 0 --number-nonblank a
run_case eof 0 --number a
run_case eof 0 --squeeze-blank a
run_case eof 0 --show-nonprinting bytes
run_case eof 0 --show-ends a
run_case eof 0 --show-tabs a
run_case eof 0 --show-all a
run_case eof 0 --n a
run_case eof 0 --squ a
run_case eof 0 --show-e a
run_case eof 0 --show-t a
run_case eof 0 --show-a a
run_case eof 0 --show-n a
run_case eof 0 --
run_case eof 0 ''
run_case eof 0 -

# Every transformation and precedence combination on text and all byte values.
run_case eof 0 a
run_case eof 0 -A a
run_case eof 0 -e a
run_case eof 0 -E a
run_case eof 0 -t a
run_case eof 0 -T a
run_case eof 0 -v bytes
run_case eof 0 -A bytes
run_case eof 0 -n a
run_case eof 0 -b a
run_case eof 0 -s a
run_case eof 0 -ns a
run_case eof 0 -bs a
run_case eof 0 -bn a
run_case eof 0 -nb a
run_case eof 0 -u a
run_case eof 0 -uuuu a
run_case eof 0 -ET a
run_case eof 0 -vET a

# Operand order, stdin reuse, cross-file state, boundaries, and failures.
run_case text 0
run_case binary 0 -v
run_case text 0 a - b
run_case text 0 - -
run_case eof 0 nonl b
run_case eof 0 -n nonl nl
run_case eof 0 -b blanks nl
run_case eof 0 -s blanks blanks
run_case eof 0 -E cr nl
run_case eof 0 -E block-cr nl
run_case eof 0 -A cr nl
run_case eof 0 p4095 p4096 p4097
run_case eof 0 p8191 p8192 p8193
run_case eof 0 missing a dir b
run_case eof 0 -- -dash
run_case eof 0 ./-dash
run_case eof 0 "space name"
run_case eof 0 a -n b
run_case eof 1 a -n b
run_case eof 0 a --show-ends b
run_case eof 1 a --show-ends b

# Self-output, descriptor-position, append, and write-failure effects.
run_effect_case()
{
    local label=$1 shell_command=$2
    local effect=$root/effect-$label
    mkdir "$effect" "$effect/g" "$effect/r" "$effect/bin"
    ln -s "$gnu" "$effect/bin/cat"
    printf 'x\n' >"$effect/g/a"; cp "$effect/g/a" "$effect/r/a"
    printf 'y\n' >"$effect/g/b"; cp "$effect/g/b" "$effect/r/b"
    set +e
    (cd "$effect/g" && env -i PATH="$effect/bin:/usr/bin:/bin" LC_ALL=C /bin/sh -c "$shell_command") \
        >"$effect/g.stdout" 2>"$effect/g.stderr"; local gs=$?
    (cd "$effect/r" && env -i RBOX="$rbox" LC_ALL=C /bin/sh -c \
        "${shell_command//cat/\"\$RBOX\" cat}") >"$effect/r.stdout" 2>"$effect/r.stderr"; local rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$effect/g.stdout" "$effect/r.stdout" \
        && cmp -s "$effect/g.stderr" "$effect/r.stderr" \
        && diff -r "$effect/g" "$effect/r" >/dev/null; then
        pass=$((pass + 1))
    else
        echo "FAIL cat effect=$label status GNU=$gs Rbox=$rs"
        diff -u "$effect/g.stdout" "$effect/r.stdout" || true
        diff -u "$effect/g.stderr" "$effect/r.stderr" || true
        diff -r "$effect/g" "$effect/r" || true
        fail=$((fail + 1))
    fi
}
run_effect_case append-self 'cat a >>a'
run_effect_case update-self 'cat a a 1<>a'
run_effect_case posix-overwrite 'cat a b >a'
run_effect_case dev-full 'cat a >/dev/full'

# Operand-aware randomized options, abbreviations, stops, files, and stdin.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-A -b -e -E -n -s -t -T -u -v -ben -AET -vET -ns -bs
    --show-all --number-nonblank --number --squeeze-blank --show-nonprinting
    --show-ends --show-tabs --n --squ --show-e --show-t --show-a --show-n
    --show --num --help --version --help=x --version=x --unknown -x --)
operands=(a b nonl blanks cr nl bytes empty dir missing - -dash --help
    'space name' '' p4095 p4096 p4097)
inputs=(eof text binary)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    rand_below 6; operand_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    for ((i=0; i<operand_count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    rand_below 2
    if ((REPLY == 1 && ${#argv[@]} > 1)); then
        for ((i=${#argv[@]}-1; i>0; i--)); do
            rand_below $((i + 1)); j=$REPLY
            tmp=${argv[$i]}; argv[$i]=${argv[$j]}; argv[$j]=$tmp
        done
    fi
    rand_below "${#inputs[@]}"; input=${inputs[$REPLY]}
    rand_below 5; posix=$((REPLY == 0 ? 1 : 0))
    run_case "$input" "$posix" "${argv[@]}"
done

echo "GNU cat complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
