#!/usr/bin/env bash
# GNU Coreutils 9.11 numfmt option, numeric, field, stream, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "numfmt-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
manifest=${RBOX_GNU_MANIFEST:-/root/rbox/tests/gnu/coreutils-9.11.tsv}
gnu_bin=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin
gnu_numfmt=${RBOX_GNU_NUMFMT:-$gnu_bin/numfmt}
iterations=${RBOX_GNU_NUMFMT_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_numfmt && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-numfmt.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture"
printf 'name value other\na 1000 x\nb 2048 y\n' >"$fixture/lines"
printf 'head\0a,1000\0b,2000\0' >"$fixture/nul"
printf '1000\n2K\nbad\n3000' >"$fixture/mixed"
printf '1000,2000,3000\n4000,5000,6000\n' >"$fixture/csv"
printf 'header one\nheader two\n1000 2048 3000\n' >"$fixture/headers"
printf '1000\n2000' >"$fixture/unterminated"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_MANIFEST=$manifest \
        RBOX_GNU_RBOX=$rbox RBOX_GNU_NATIVE=numfmt RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" "$runner" numfmt "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL numfmt case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input empty "$@"; }

# Complete option table, abbreviations, required/optional arguments, and errors.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -zz 1000
run_case -d
run_case --delimiter
run_case --field
run_case --from
run_case --from-unit
run_case --to
run_case --to-unit
run_case --round
run_case --padding
run_case --suffix
run_case --unit-separator
run_case --format
run_case --invalid
run_case --grouping=x
run_case --debug=x
run_case --zero-terminated=x
run_case --delimiter=ab 1
run_case --delimiter= 1
run_case -d '' 1
run_case -d, 1,2
run_case --fro=si 1K
run_case --from=x 1
run_case --to=x 1
run_case --round=x 1
run_case --invalid=x 1
run_case --header=0
run_case --header=x
run_case --padding=0 1
run_case --from-unit=0 1
run_case --to-unit=0 1
run_case --grouping --format=%f 1
run_case --grouping --to=si 1
run_case operand --version
run_case -- --help

# Decimal parsing, unit multiplication/division, suffix families, and rounding.
run_case 0
run_case 1234
run_case 1.25
run_case .5
run_case 1.
run_case 1e9
run_case -- -1234
run_case 915339622755539213
run_case 999999999999999999999999999999999
run_case 9999999999999999999999999999999999
run_case --from=si 1K
run_case --from=si 1k
run_case --from=iec 1K
run_case --from=auto 1Ki
run_case --from=iec-i 1Ki
run_case --from=iec-i 12M
run_case --from=auto 4Mi
run_case --from=auto 4M
run_case --from=si 4Mi
run_case --from=si 4MJ
run_case --from=auto 4MiJ
run_case --from-unit=512 4
run_case --from-unit=Ki 30
run_case --from-unit=2Ki 30
run_case --to-unit=512 2048
run_case --to-unit=Ki 4096
run_case --to=si 999
run_case --to=si 1000
run_case --to=si 9999
run_case --to=iec 1025
run_case --to=iec-i 2048
run_case --to=si --round=up 3501
run_case --to=si --round=down 3501
run_case --to=si --round=from-zero 3501
run_case --to=si --round=towards-zero 3501
run_case --to=si --round=nearest 3550
run_case --to-unit=1024 --round=towards-zero -- -6000.00
run_case --to-unit=1024 --round=up -- -6000.00
run_case --from=si --to=si 999Q
run_case --from=si --to=si 1000Q
run_case --to=si 6543219876543210000000000000000000

# Formatting, suffixes, fields, delimiters, invalid modes, and headers.
run_case --padding=10 5
run_case --padding=-10 5
run_case --format=%06f 1234
run_case --format=--%10.2f-- 12.3
run_case --format=%%x%f%%y 1
run_case --format=%-10f 12
run_case --format=%010.2f 12.3
run_case --format=%f 1
run_case --format=%.0f 1.5
run_case --format=%.20f 1.25
run_case --format=x 1
run_case --format=%d 1
run_case --format=%f%f 1
run_case --format=% 1
run_case --format=%.-1f 1
run_case --suffix=Foo --to=si 7000Foo
run_case --suffix=Foo --to=si 7000
run_case --unit-separator=__ --to=iec-i 2048
run_case --unit-separator=' ' --from=si '5 K'
run_case -d, --field=2 --to=si 1,1000,2
run_case --field=2-4 --to=si 1000 2000 3000 4000 5000
run_case --field=1,2 --to=si 1000 2000 3000 4000
run_case --field=- --to=si 1000 2000
run_case --field=0 1
run_case --field=3-2 1
run_case --field=A 1
run_case --field=1 --field=2 1
run_case --field=18446744073709551615 1
run_case --invalid=fail abc 1000 bad
run_case --invalid=warn abc 1000
run_case --invalid=ignore abc
run_case --invalid=abort abc 1000
run_case --debug --to=si 1000
run_case --debug --grouping --from=si 4K
run_case --debug 1
run_case --debug --header 1
run_input lines --header --field=2 --to=si
run_input lines --header=2 --field=2 --to=iec
run_input nul -z --header -d, --field=2 --to=si
run_input mixed --invalid=fail --from=auto --to=si
run_input csv -d, --field=2- --to=si
run_input headers --header=2 --field=1- --to=si
run_input unterminated --to=si
run_input empty --to=si

# close_stdout and reusable-record streaming boundaries.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_numfmt" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" numfmt "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL numfmt /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full --to=si 1000

large_input=$root/large-input
printf -v record '%*s' 999 ''
record=${record// /1}
set +o pipefail
"$gnu_bin/yes" "$record" | "$gnu_bin/head" -n 35000 >"$large_input"
set -o pipefail
gstatus=0 rstatus=0
(ulimit -v 24576; LC_ALL=C "$gnu_numfmt" --invalid=ignore <"$large_input" >/dev/null) || gstatus=$?
(ulimit -v 24576; LC_ALL=C "$rbox" numfmt --invalid=ignore <"$large_input" >/dev/null) || rstatus=$?
if [[ $gstatus == 0 && $rstatus == 0 && $("$gnu_bin/stat" -c %s "$large_input") == 35000000 ]]; then
    pass=$((pass + 1))
else
    echo "FAIL numfmt bounded streaming status=$gstatus/$rstatus"
    fail=$((fail + 1))
fi

# Stable random combinations of every option family and representative operands.
options=(--from=none --from=auto --from=si --from=iec --from=iec-i
    --from-unit=1 --from-unit=512 --from-unit=Ki --to=none --to=si
    --to=iec --to=iec-i --to-unit=1 --to-unit=512 --round=up --round=down
    --round=from-zero --round=towards-zero --round=nearest --padding=8
    --padding=-8 --suffix= --suffix=Foo --unit-separator= --unit-separator=_
    --grouping --header --header=2 --format=%f --format=%.2f --format=%08.2f
    --invalid=abort --invalid=fail --invalid=warn --invalid=ignore --debug -z
    -d, --field=1 --field=2 --field=1-3 --field=- --)
operands=(0 1 1.0 .5 999 1000 1024 3501 -6000 1K 1Ki 4Mi 4MJ 999Q
    1000Q 915339622755539213 10000000000000000000 abc '' - --help
    '1,1000,2' 'A 1000 2000 B' '4 K')
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration = 0; iteration < iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    for ((i = 0; i < option_count; i++)); do
        rand_below "${#options[@]}"; argv+=("${options[REPLY]}")
    done
    rand_below 5; operand_count=$REPLY
    for ((i = 0; i < operand_count; i++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[REPLY]}")
    done
    run_input mixed "${argv[@]}"
done

printf 'numfmt-complex: %d passed, %d failed (seed=%s iterations=%s)\n' \
    "$pass" "$fail" "$seed" "$iterations"
((fail == 0))
