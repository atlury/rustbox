#!/usr/bin/env bash
# GNU Coreutils 9.11 tr option/set grammar, byte streaming, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=/opt/gnu/coreutils-9.11/bin/tr
iterations=${RBOX_GNU_TR_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260904}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
[[ -x $runner && -x $rbox && -x $gnu ]] || exit 2
fixture=$(mktemp -d /tmp/rbox-gnu-tr-complex.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
printf 'alpha  0011\nBETA\txyz...\n' >"$fixture/text"
: >"$fixture/empty"; : >"$fixture/allbytes"
for ((byte=0;byte<256;byte++)); do printf -v octal '%03o' "$byte"; printf "%b" "\\$octal" >>"$fixture/allbytes"; done
pass=0 fail=0 case_number=0
run_case() {
    case_number=$((case_number+1)); local input=${case_stdin:-$fixture/text}
    if RBOX_GNU_NATIVE=tr RBOX_GNU_STDIN="$input" "$runner" tr "$@" >"$fixture/log" 2>&1; then pass=$((pass+1)); else
        local status=$?; fail=$((fail+1)); printf 'FAIL tr case=%d status=%d seed=%s argv=' "$case_number" "$status" "$seed"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
    unset case_stdin
}

# GNU tr deliberately stops option parsing at STRING1. Exercise every short
# option, cluster, repetition, terminator, hidden AIX flag, and arity branch.
for args in '' '-c' '-C' '-d' '-s' '-t' '-A' '-cd' '-cs' '-ds' '-dst' '-cCdstA' \
    '-x' '-cx' '--' '-- a' 'a' 'a b' 'a b c' '-d a' '-d a b' '-s a' \
    '-ds a' '-ds a b' 'ah -H' 'a --help' 'a -d'; do
    read -r -a words <<<"$args"; run_case "${words[@]}"
done

longs=(complement delete squeeze-repeats truncate-set1 help version)
for name in "${longs[@]}"; do
    for ((n=1;n<=${#name};n++)); do run_case "--${name:0:n}"; done
    run_case "--$name=x"
done
run_case --unknown; run_case ---help; run_case --complement --delete a

# Every construct family, class, escape, validation rule, complement mode,
# mapping extension/truncation, and arbitrary-byte membership path.
sets=(
    'a z' 'a-z A-Z' 'a-a z' 'a\-z A-Z' 'a\055b def'
    '\a\b\f\n\r\t\v X' '\0-\7 x' '\377 z' '[=a=] x'
    '[:alnum:] x' '[:alpha:] x' '[:blank:] x' '[:cntrl:] x'
    '[:digit:] x' '[:graph:] x' '[:lower:] [:upper:]' '[:print:] x'
    '[:punct:] x' '[:space:] x' '[:upper:] [:lower:]' '[:xdigit:] x'
    'abcd [x*]' 'abcd [x*0]' 'abcd [x*4]' 'abcd [x*04]'
    'a[b*3]c xyzxy' '[a-z] x' '[]*] x' 'z-a x' '[::] x' '[==] x'
    '[:bad:] x' '[=ab=] x' '[x*08] y' '[x*] y' 'a [x*][y*]'
)
for spec in "${sets[@]}"; do read -r -a words <<<"$spec"; case_stdin=$fixture/allbytes; run_case "${words[@]}"; done
for args in '-c a x' '-C a x' '-ct a xyz' '-cs [:alnum:] [x*]' \
    '-dc a' '-dC a' '-sc a' '-sC a' '-ds a x' '-dcs [:lower:] n-rs-z' \
    'a ' '-t a ' '[:upper:] 0-9' '[:upper:]x [:lower:]' \
    'A-Z[:lower:] a-y[:upper:]' '[:upper:][:lower:] [:upper:]a-z'; do
    read -r -a words <<<"$args"; case_stdin=$fixture/allbytes; run_case "${words[@]}"
done

# Error rendering, UINTMAX_MAX's reserved state value, and a valid enormous
# repeat that must remain a construct state instead of becoming an allocation.
for args in '\2-\1 x' '\400-\1 x' '[x*18446744073709551615] y'; do
    read -r -a words <<<"$args"; case_stdin=$fixture/empty; run_case "${words[@]}"
done
case_stdin=$fixture/empty; run_case -t '[x*18446744073709551614]' ''

# GNU registers close_stdout before option parsing.  Check ordinary filtered
# output plus the help/version early exits, and preserve errno on read errors.
write_case() {
    case_number=$((case_number+1)); local gs=0 rs=0
    "$gnu" "$@" <"$fixture/text" >/dev/full 2>"$fixture/ge" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=tr "$rbox" tr "$@" <"$fixture/text" \
        >/dev/full 2>"$fixture/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$fixture/ge" "$fixture/re"; then
        pass=$((pass+1))
    else
        fail=$((fail+1)); printf 'FAIL tr output=/dev/full GNU=%d Rbox=%d argv=' "$gs" "$rs"; printf ' %q' "$@"; printf '\n'
        diff -u "$fixture/ge" "$fixture/re" || true
    fi
}
write_case a b
write_case --help
write_case --version

case_number=$((case_number+1)); gs=0; rs=0
"$gnu" a b <"$fixture" >"$fixture/go" 2>"$fixture/ge" || gs=$?
_RBOX_TEST_NATIVE_COREUTILS=tr "$rbox" tr a b <"$fixture" \
    >"$fixture/ro" 2>"$fixture/re" || rs=$?
if [[ $gs == "$rs" ]] && cmp -s "$fixture/go" "$fixture/ro" \
    && cmp -s "$fixture/ge" "$fixture/re"; then
    pass=$((pass+1))
else
    fail=$((fail+1)); echo "FAIL tr read-directory GNU=$gs Rbox=$rs"
    diff -u "$fixture/ge" "$fixture/re" || true
fi

state=$((seed & 2147483647))
rand() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$state; }
options=(-c -C -d -s -t -A -cd -cs -ds -dst -cCdstA -x -cx --complement --delete
    --squeeze-repeats --truncate-set1 --c --d --s --t --help --version
    --help=x --version=x --unknown --)
operands=(a b '' a-z z-a A-Z '[:lower:]' '[:upper:]' '[:digit:]' '[:bad:]'
    '[=a=]' '[==]' '[x*]' '[x*0]' '[x*3]' '[x*03]' '[x*08]' '\0-\377'
    '\n' 'a\-z' -H --help -d)
for ((iteration=1;iteration<=iterations;iteration++)); do
    argv=(); rand; option_count=$((REPLY%6)); for ((j=0;j<option_count;j++)); do rand; argv+=("${options[REPLY%${#options[@]}]}"); done
    rand; operand_count=$((REPLY%4)); for ((j=0;j<operand_count;j++)); do rand; argv+=("${operands[REPLY%${#operands[@]}]}"); done
    # Preserve getopt's stop-at-first-operand grammar: arbitrary shuffling is
    # intentional and makes option-looking STRING operands common.
    rand; if ((REPLY%2)); then for ((j=${#argv[@]}-1;j>0;j--)); do rand; k=$((REPLY%(j+1))); tmp=${argv[j]}; argv[j]=${argv[k]}; argv[k]=$tmp; done; fi
    rand; case_stdin=$([[ $((REPLY%3)) == 0 ]] && echo "$fixture/allbytes" || echo "$fixture/text")
    run_case "${argv[@]}"
done

echo "GNU tr complex: $pass pass, $fail fail (seed=$seed)"
((fail==0))
