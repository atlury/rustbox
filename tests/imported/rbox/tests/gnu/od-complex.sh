#!/usr/bin/env bash
# GNU Coreutils 9.11 od grammar, representation, stream, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u
[[ -f /etc/apk/repositories ]] || { echo "od-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
seed=${RBOX_GNU_SEED:-20260824}
iterations=${RBOX_GNU_FUZZ_CASES:-192}
root=$(mktemp -d /tmp/rbox-gnu-od-complex.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
input=$root/input
awk 'BEGIN { for (i = 0; i < 512; i++) printf "%c", i % 256 }' >"$input"
printf '\0\0abcdefghijklmnop\0short\0a b c d e f\0unterminated' >>"$input"
repeat=$root/repeat
dd if=/dev/zero bs=16 count=4 2>/dev/null >"$repeat"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=od RBOX_GNU_STDIN="$input" "$runner" od "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL od case=%d seed=%s argv=' "$case_number" "$seed"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_with_input()
{
    local source=$1; shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=od RBOX_GNU_STDIN="$source" "$runner" od "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL od case=%d seed=%s argv=' "$case_number" "$seed"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=od RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_STDIN="$input" \
        "$runner" od "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL od POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_prefix()
{
    local bytes=$1; shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=od RBOX_GNU_PREFIX_BYTES="$bytes" RBOX_GNU_STDIN="$input" \
        "$runner" od "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL od bounded case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}

# Complete public grammar, exact/abbreviated long options, permutation,
# accumulative old/new formats, boundaries, duplicate suppression and trailers.
run_case --help
run_case --version
run_case
run_case -A d -N 65
run_case -A o -N65
run_case -A x --read-bytes=65
run_case -A n --read=65
run_case --address-radix=dox -N32
run_case --endian=big -t x2 -N33
run_case --endian=little -t x8 -N33
run_case --end=b -t u4 -N33
run_case --end=l -t d8 -N33
run_case -j 017 -N 37
run_case --skip-bytes=0x11 --read-bytes=1K
run_case -j1b -N33
run_case -N0
run_case -N1
run_case -N17
run_case -w1 -t x1 -N17
run_case -w3 -t x2 -N17
run_case -w7 -t x4 -N17
run_case -w16 -t x8 -N33
run_case -w -N65
run_case --width -N65
run_case --width=64 -N129
run_with_input "$repeat"
run_with_input "$repeat" -v
run_with_input "$repeat" --output-duplicates
run_case -a -N65
run_case -b -N65
run_case -c -N65
run_case -d -N65
run_case -D -N65
run_case -e -N65
run_case -F -N65
run_case -f -N65
run_case -H -N65
run_case -X -N65
run_case -i -N65
run_case -I -N65
run_case -L -N65
run_case -l -N65
run_case -O -N65
run_case -B -N65
run_case -o -N65
run_case -s -N65
run_case -h -N65
run_case -x -N65
run_case -abcDdfHiIlOoS3svx -N65
run_case -t a -t c -t d1d2d4d8 -N33
run_case -t uCuSuIuL -t o1o2o4o8 -N33
run_case -t xCxSxIxL -N33
run_case -t fBfHfFfDfL -N64
run_case -t x1z -N33
run_case -t x2z -t cz -w16 -N33
run_case -S3 -N128
run_case --strings -N128
run_prefix 256 --strings=0 -N64
run_case -S 10 -N128
run_case -A n -S3 -N128
run_case -j2 -S3 -N128
run_case --traditional +2 +10
run_case --traditional -A n +2 +10
run_case --traditional -t x2 -t c +2 +10
run_posix -N32 --endian=big -t x2
run_posix -N32 -t x2 --endian=big

# Invalid/ambiguous spellings, arguments, semantic conflicts and supported-size checks.
run_case --help=x
run_case --version=x
run_case --unknown
run_case -q
run_case --address-radix=
run_case --address-radix=q
run_case --endian=
run_case --endian=middle
run_case -j
run_case -j nope
run_case -j -1
run_case --read-bytes=1foo
run_case -N -1
run_case -w0
run_case -w-1
run_case -w1K
run_case -t ''
run_case -t q
run_case -t x3
run_case -t x16
run_case -t f1
run_case -t f3
run_case -S3 -t c
run_case --traditional a b c d

# Seeded, grammar-aware combinations.  Every generated successful data path is
# bounded by -N, while parser failures and standard options terminate naturally.
state=$((seed & 2147483647))
next_random() { state=$(((state * 1103515245 + 12345) & 2147483647)); }
addresses=(d o x n)
endians=(big little b l)
formats=(a c d1 d2 d4 d8 u1 u2 u4 u8 o1 o2 o4 o8 x1 x2 x4 x8 fB fH fF fD fL x1z cz d2z)
old_formats=(-a -b -c -d -D -e -F -f -H -X -i -I -L -l -O -B -o -s -h -x)
widths=(1 2 4 8 16 24 32 64)
counts=(0 1 7 16 31 64 95 128)
skips=(0 1 07 0x10 31 1b 1K)
for ((iteration=0; iteration<iterations; iteration++)); do
    next_random; bits=$state; argv=()
    next_random; argv+=(-N "${counts[state % ${#counts[@]}]}")
    ((bits & 1)) && { next_random; argv+=(-A "${addresses[state % ${#addresses[@]}]}"); }
    ((bits & 2)) && { next_random; argv+=(--endian="${endians[state % ${#endians[@]}]}"); }
    ((bits & 4)) && { next_random; argv+=(-j "${skips[state % ${#skips[@]}]}"); }
    ((bits & 8)) && { next_random; argv+=(-w"${widths[state % ${#widths[@]}]}"); }
    ((bits & 16)) && argv+=(-v)
    if ((bits & 32)); then
        next_random; argv+=(-t "${formats[state % ${#formats[@]}]}")
        next_random; ((state & 1)) && argv+=(--format="${formats[state % ${#formats[@]}]}")
        next_random; ((state & 1)) && argv+=("${old_formats[state % ${#old_formats[@]}]}")
    elif ((bits & 64)); then
        next_random; argv+=("${old_formats[state % ${#old_formats[@]}]}")
        next_random; ((state & 1)) && argv+=("${old_formats[state % ${#old_formats[@]}]}")
    else
        next_random; argv+=(-S "$((1 + state % 12))")
    fi
    next_random
    if ((state % 5 == 0)); then
        invalid=(--endian=middle -w0 -t x3 -q --unknown --address-radix=q)
        next_random; argv+=("${invalid[state % ${#invalid[@]}]}")
    fi
    run_case "${argv[@]}"
done

echo "GNU od complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
