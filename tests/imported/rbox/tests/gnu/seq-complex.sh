#!/usr/bin/env bash
# GNU Coreutils 9.11 seq option, numeric, format, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
gnu_seq=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/seq
iterations=${RBOX_GNU_SEQ_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && -x $rbox && -x $gnu_seq && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-seq.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=seq "$runner" seq "$@" >"$root/result" 2>&1; then pass=$((pass + 1));
    else printf 'FAIL seq case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"; fail=$((fail + 1)); fi
}

# Complete option parser, long abbreviations, clusters, and stopping rules.
run_case
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --equal-width 3
run_case --equal 3
run_case --format='%.2f' 1 2
run_case --for='%.1e' 1 2
run_case --separator=, 1 3
run_case --sep='::' 1 3
run_case -w 3
run_case -s, 1 3
run_case -s , 1 3
run_case -f%.2f 1 2
run_case -f '%.2f' 1 2
run_case -ws, 1 3
run_case -sw, 1 3
run_case -wf%.1f 1 2
run_case -- 3
run_case -- -1
run_case -- -nan
run_case --help=x
run_case --version=x
run_case --equal-width=x 3
run_case --format
run_case --separator
run_case -f
run_case -s
run_case --unknown
run_case -x
run_case -wx
run_case 1 --help
run_case 1 -w
run_case 1 -s, 3
run_case -1 -w 3
run_case -.5 .5

# Operand counts, direction, signs, zero increments, and invalid numbers.
run_case 5
run_case -1
run_case 3 7
run_case 7 3
run_case 1 -1 3
run_case 3 -1 1
run_case -3 1 3
run_case -3 -1 -5
run_case +1 +1 +3
run_case -0 2
run_case 1 -0
run_case 1 0 2
run_case 1 -0 2
run_case 1 0.0 2
run_case 1 -0.0e-10 2
run_case nan
run_case 'nan(payload)'
run_case NaN 2
run_case -- -nan
run_case 1 nan 2
run_case 1 1 nan
run_case invalid
run_case 1x
run_case 1e+
run_case '1 '
run_case ''
run_case 1 2 3 4

# Fixed/scientific/hex inputs, endpoint rounding, and precision inference.
run_case .8 .1 .9
run_case .8 1e-1 .9
run_case .8 1e-2 .81
run_case .89999 1e-7 .8999901
run_case 0 .000001 .000003
run_case .1 .99 1.99
run_case 10.8 .1 10.95
run_case .1 -.1 -.2
run_case 1.1e1 12
run_case 11 1.2e1
run_case 1 0x1p-1 2
run_case 0xF423F 0xF4240
run_case 1 .1 0x2
run_case 1e-3 1
run_case 1e3 1002
run_case 1e-9223372036854775808
run_case -f '%La' 0 1 0
run_case -f '%.36Lg' 9007199254740993 9007199254740993 9007199254740993
run_case -f '%La' 1e4000 1e4000 1e4000
run_case -f '%La' 0x1p-16494 0x1p-16494 0x1p-16494

# Equal width across signs, decimals, exponents, and precision changes.
run_case -w 1 10
run_case -w 1 -1 -1
run_case -w -.1 .1 .11
run_case -w 1 3.0
run_case -w .8 1e-2 .81
run_case -w 1 .5 2
run_case -w +1 2
run_case -w 9 .5 10
run_case -w -1e-3 1
run_case -w -1.0e-4 1
run_case -w 999 1e3
run_case -w 1.1e4
run_case -w 1.10000e5 1.10000e5
run_case -ws, 0x2
run_case -w -f%.1f 1 2

# Separators including empty, whitespace, newlines, option-looking data.
run_case -s, 1 4
run_case -s:: 1 3
run_case -s '' 1 3
run_case -s ' ' 1 3
run_case -s $'\nX' 1 3
run_case --separator=-w 1 3
run_case -s, -1 1

# Every accepted conversion family, layout text, flags, and invalid formats.
for conversion in f e E g G a A; do
    run_case -f "%${conversion}" 1 2
    run_case -f "pre:%+08.2${conversion}:post" 1 2
done
run_case -f '%%%g%%' 1
run_case -f '% -3.0f' -1 0
run_case -f '%#g' 1 2
run_case -f "%'.2f" 1000 1001
run_case -f '%Lf' 1
run_case -f '%.100001f' 0 1 0
run_case -f '' 1
run_case -f 'literal' 1
run_case -f '%' 1
run_case -f '%g%' 1
run_case -f '%g%g' 1
run_case -f '%d' 1
run_case -f '%s' 1
run_case -f '%*f' 1

# close_stdout parity for the integer fast path, help, and version.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_seq" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" seq "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        printf 'FAIL seq /dev/full argv='; printf ' %q' "$@"
        printf ' status=%s/%s\n' "$gstatus" "$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full 1 3
compare_full --help
compare_full --version

# More than 38 MiB of generated decimal output stays inside the fixed output
# buffer rather than accumulating in memory.
if (ulimit -v 24576; LC_ALL=C "$rbox" seq 1 5000000 >/dev/null); then
    pass=$((pass + 1))
else
    echo 'FAIL seq bounded five-million-number stream'
    fail=$((fail + 1))
fi

# Arbitrary-length decimal fast path and leading-zero normalization.
run_case 000 02
run_case 00000000000000000000000000000000000000009 00000000000000000000000000000000000000011
run_case 9999999999999999999999999999999999999999 10000000000000000000000000000000000000001
run_case 10000000000000000000000000000000000000000 2 10000000000000000000000000000000000000004

# Stable randomized option/format/operand grammar with bounded finite ranges.
options=(-w -s, -s:: -s'' -f%.0f -f%.2f -f%g -f%a
    --equal-width --equal --separator=, --sep=:: --format=%.1f --for=%g
    --help --version --help=x --version=x --unknown -x --)
numbers=(-3 -2 -1 -0 0 .1 .5 1 1.0 1e0 2 3 4 5 0x1p0 0x2)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 4; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 4; operand_count=$((REPLY + 1))
    for ((i=0; i<operand_count; i++)); do rand_below "${#numbers[@]}"; argv+=("${numbers[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU seq complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
