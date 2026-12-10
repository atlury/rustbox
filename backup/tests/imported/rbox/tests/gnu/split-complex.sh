#!/bin/bash
# GNU Coreutils 9.11 split full option grammar, effects, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/split
iterations=${RBOX_GNU_SPLIT_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
fixture=$(mktemp -d /tmp/rbox-gnu-split-complex.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
printf 'alpha\nbeta beta\n\ngamma\nlast' >"$fixture/in"
printf 'a:b::c:' >"$fixture/colon"
printf a >"$fixture/one"
: >"$fixture/empty"
for ((line=1; line<=50; line++)); do printf '%d\n' "$line"; done >"$fixture/digits"
pass=0 fail=0 case_number=0
run_case() {
    case_number=$((case_number + 1)); local -a environment=(RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=split RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1)
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if [[ -n ${case_input:-} ]]; then
        environment+=(RBOX_GNU_STDIN="$case_input")
    elif [[ ${case_stdin:-0} == 1 ]]; then
        environment+=(RBOX_GNU_STDIN="$fixture/in")
    fi
    if env "${environment[@]}" "$runner" split "$@" >"$fixture/log" 2>&1; then pass=$((pass + 1)); else
        local status=$?; fail=$((fail + 1)); printf 'FAIL split case=%d status=%d seed=%s argv=' "$case_number" "$status" "$seed"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
    unset case_posix case_stdin case_input
}

shorts=(-a2 -b3 -C4 -d -e -l2 -n3 -t: -u -x -12 -deux -a -b -C -l -n -t -Z)
for option in "${shorts[@]}"; do read -r -a words <<<"$option"; run_case "${words[@]}" in out; done
longs=(suffix-length additional-suffix bytes line-bytes numeric-suffixes hex-suffixes
    elide-empty-files filter lines number separator unbuffered verbose help version)
for name in "${longs[@]}"; do
    for ((n=1;n<=${#name};n++)); do run_case "--${name:0:n}"; done
    run_case "--$name=x"
done
run_case ---io-blksize=1 -C3 in out; run_case ---io=7 -C3 in out
run_case --; run_case -- in out; run_case --unknown; run_case ---help
run_case -t: -a0 -e --hex-suffixes=e colon -l1 --numeric-suffixes
# Regression for the finite-stdin l/N state: this used to spin after EOF.
case_input=$fixture/one; run_case -n l/2
# GNU split intentionally groups obsolete numeric options by getopt's
# pre-call optind.  Permuting the first cluster past an operand therefore
# drops its first digit from the accumulated line count.
run_case ---io-blksize=1 in -12 empty
run_case -123 digits numeric-before
run_case digits -123 numeric-after

run_output_failure() {
    case_number=$((case_number + 1))
    [[ -c /dev/full ]] || { echo 'split-complex: /dev/full must be a character device' >&2; exit 2; }
    set +e
    (cd "$fixture" && env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 "$gnu" "$@" \
        </dev/null >/dev/full 2>gnu.err); gstatus=$?
    (cd "$fixture" && env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=split "$rbox" split "$@" \
        </dev/null >/dev/full 2>rbox.err); rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$fixture/gnu.err" "$fixture/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL split stdout-full case=$case_number GNU=$gstatus Rbox=$rstatus argv=$(printf ' %q' "$@")"
        diff -u "$fixture/gnu.err" "$fixture/rbox.err" || true
    fi
}
run_output_failure --help
run_output_failure --version
run_output_failure -n 1/2 in

state=$((seed & 2147483647))
rand() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$state; }
options=(-a0 -a1 -a2 -a3 -b1 -b2 -b3 -b1K -C1 -C2 -C3 -C7 -d -e -l1 -l2
    -n1 -n2 -n3 -n1/3 -n2/3 -nl/3 -nl/2/3 -nr/3 -nr/2/3 -t: -t\\0 -u -x
    -1 -12 --suffix-length=2 --additional-suffix=.part --bytes=4 --line-bytes=5
    --numeric-suffixes --numeric-suffixes=8 --hex-suffixes --hex-suffixes=e
    --elide-empty-files '--filter=cat >$FILE.f' --filter=false --lines=2
    --number=3 --number=l/3 --number=r/3 --separator=: --unbuffered --verbose
    ---io-blksize=1 ---io-blksize=7 --help --version --help=x --version=x --unknown --)
operands=(in empty colon missing - out extra --help -dash '')
for ((iteration=1;iteration<=iterations;iteration++)); do
    argv=(); rand; option_count=$((REPLY%7)); for ((j=0;j<option_count;j++)); do rand; argv+=("${options[REPLY%${#options[@]}]}"); done
    rand; operand_count=$((REPLY%4)); for ((j=0;j<operand_count;j++)); do rand; argv+=("${operands[REPLY%${#operands[@]}]}"); done
    rand; if ((REPLY%2)); then for ((j=${#argv[@]}-1;j>0;j--)); do rand; k=$((REPLY%(j+1))); tmp=${argv[j]}; argv[j]=${argv[k]}; argv[k]=$tmp; done; fi
    ((iteration%2==0)) && case_posix=1
    rand; ((REPLY%3==0)) && case_stdin=1
    run_case "${argv[@]}"
done

echo "GNU split complex: $pass pass, $fail fail (seed=$seed)"
((fail == 0))
