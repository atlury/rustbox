#!/usr/bin/env bash
# GNU Coreutils 9.11 factor option grammar, integer boundaries, and argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "factor-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
iterations=${RBOX_GNU_FACTOR_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
fixture=$(mktemp -d /tmp/rbox-gnu-factor-complex.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
printf '0 1 2 12 97\n3000\n' >"$fixture/input"
pass=0 fail=0 case_number=0
run_case() {
    case_number=$((case_number + 1)); local -a environment=(RBOX_GNU_NATIVE=factor RBOX_GNU_STDIN="$fixture/input")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" factor "$@" >"$fixture/log" 2>&1; then pass=$((pass + 1)); else
        local status=$?; fail=$((fail + 1)); printf 'FAIL factor case=%d status=%d seed=%s argv=' "$case_number" "$status" "$seed"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
    unset case_posix
}

for args in '' '0' '1' '+1' '  +7' '12 97' '-h 3000' '-hh 3000' \
    '3000 -h' '3000 --exponents' '-- 12' '-- -1' '-1' '-x' '-hx' 'a 4' \
    '18446744073709551615' '340282366920938463463374607431768211455' \
    '340283387768039226278764997555590506601633891'; do
    read -r -a words <<<"$args"; run_case "${words[@]}"
done
case_posix=1; run_case 3000 -h
case_posix=1; run_case -h 3000 --exponents

longs=(exponents help version)
for name in "${longs[@]}"; do
    for ((n=1; n<=${#name}; n++)); do run_case "--${name:0:n}"; done
    run_case "--$name=x"
done
run_case ---debug 97; run_case ---debug=x; run_case --unknown; run_case ---help
# Strong pseudoprimes that exercise the base-2 MR to Selfridge/Lucas handoff.
run_case 3215031751
run_case 3825123056546413051
run_case 318665857834031151167461
run_case 3317044064679887385961981

# factor.c registers close_stdout before option parsing and reports errno for
# ordinary, exponent, help, and version output failures.
output_case()
{
    case_number=$((case_number + 1)); local gs=0 rs=0
    "$gnu" "$@" >/dev/full 2>"$fixture/ge" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=factor "$rbox" factor "$@" >/dev/full \
        2>"$fixture/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$fixture/ge" "$fixture/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL factor output=/dev/full GNU=%d Rbox=%d argv=' "$gs" "$rs"; printf ' %q' "$@"; printf '\n'
        diff -u "$fixture/ge" "$fixture/re" || true
    fi
}
gnu=/opt/gnu/coreutils-9.11/bin/factor
output_case 12
output_case -h 3000
output_case --help
output_case --version

state=$((seed & 2147483647))
rand() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$state; }
options=(-h -hh -x -hx --exponents --e --ex --help --version --help=x --version=x --exponents=x --unknown ---debug ---debug=x --)
operands=(0 1 2 9 12 97 3000 4294967293 158909489063877810457
    340282366920938463463374607431768211456 340283387768039226278764997555590506601633891
    +7 -1 a '' '  +7')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand; count=$((REPLY % 7)); for ((j=0;j<count;j++)); do rand; argv+=("${options[REPLY % ${#options[@]}]}"); done
    rand; count=$((REPLY % 4)); for ((j=0;j<count;j++)); do rand; argv+=("${operands[REPLY % ${#operands[@]}]}"); done
    rand; if ((REPLY % 2)); then for ((j=${#argv[@]}-1;j>0;j--)); do rand; k=$((REPLY%(j+1))); tmp=${argv[j]}; argv[j]=${argv[k]}; argv[k]=$tmp; done; fi
    ((iteration % 2 == 0)) && case_posix=1
    run_case "${argv[@]}"
done

echo "GNU factor complex: $pass pass, $fail fail (seed=$seed)"
((fail == 0))
