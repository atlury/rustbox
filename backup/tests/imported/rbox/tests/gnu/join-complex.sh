#!/usr/bin/env bash
# GNU Coreutils 9.11 join parser, record, field, ordering, and seeded fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "join-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_join=/opt/gnu/coreutils-9.11/bin/join
iterations=${RBOX_GNU_JOIN_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-join.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf '1 a A\n2 b B\n2 c C\n4 d D\n6\n' >"$fixture/f1"
printf '1 x X\n2 y Y\n2 z Z\n3 q Q\n6 tail\n' >"$fixture/f2"
printf 'key left one\na A 1\nb B 2\n' >"$fixture/header1"
printf 'key right two\na X 9\nb Y 8\n' >"$fixture/header2"
printf 'a one\nB two\nc three\n' >"$fixture/case1"
printf 'A x\nb y\nC z\n' >"$fixture/case2"
printf '1:a::A\n2:b:B\n3::C\n' >"$fixture/colon1"
printf '1:x:X\n2::Y\n4:z:Z\n' >"$fixture/colon2"
printf '2 second\n1 first\n3 third\n' >"$fixture/unsorted1"
printf '1 one\n3 three\n' >"$fixture/unsorted2"
printf '\n1 a\n' >"$fixture/blank1"
printf '\n1 b\n' >"$fixture/blank2"
printf '1 a\n2 b' >"$fixture/nonl1"
printf '1 x\n2 y' >"$fixture/nonl2"
printf '1\0a\0b\0' >"$fixture/nul1"
printf '1\0a\0c\0' >"$fixture/nul2"
printf 'a 1 2\nb 1\nd 1 2\n' >"$fixture/auto1"
printf 'a 3 4\nb 3 4\nc 3 4\n' >"$fixture/auto2"
printf '2 a\n1 b\n' >"$fixture/order-field1"
printf '2 c\n1 d' >"$fixture/order-field2"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=join RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/f1" "$runner" join "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL join case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}

run_case --help
run_case --version
run_case --he
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case --c
run_case -x
run_case -a
run_case -e
run_case -1
run_case -2
run_case -j
run_case -o
run_case -t
run_case -v
run_case
run_case f1
run_case f1 f2 extra
run_case - -
run_case missing f2
run_case f1 missing
run_case f1 f2
run_case - f2
run_case f1 -
run_case -- f1 f2
run_case -a 1 f1 f2
run_case -a 2 f1 f2
run_case -a1 -a2 f1 f2
run_case -v 1 f1 f2
run_case -v2 f1 f2
run_case -v1 -v2 f1 f2
run_case -a1 -v2 f1 f2
run_case -a 0 f1 f2
run_case -a 3 f1 f2
run_case -a x f1 f2
run_case -1 1 -2 1 f1 f2
run_case -1 2 -2 2 f1 f2
run_case -11 -21 f1 f2
run_case -j 1 f1 f2
run_case -j2 f1 f2
run_case -j1 f1 f2
run_case -j1 2 f1 f2
run_case -j2 1 f1 f2
run_case -j12 f1 f2
run_case -1 1 -1 2 f1 f2
run_case -j 1 -2 2 f1 f2
run_case -1 0 f1 f2
run_case -1 x f1 f2
run_case -1 999999999999999999999999999999 f1 f2
run_case -i case1 case2
run_case --ignore-case case1 case2
run_case --ign case1 case2
run_case -t : colon1 colon2
run_case -t: colon1 colon2
run_case -t '' f1 f2
run_case -t '\0' nul1 nul2
run_case -t :: colon1 colon2
run_case -t : -t : colon1 colon2
run_case -t : -t , colon1 colon2
run_case -e EMPTY -a1 f1 f2
run_case -e '' -a2 f1 f2
run_case -e A -e A f1 f2
run_case -e A -e B f1 f2
run_case -o 0 f1 f2
run_case -o 1.2 f1 f2
run_case -o 2.2 f1 f2
run_case -o 0,1.2,2.2 f1 f2
run_case -o '0 1.2 2.2' f1 f2
run_case -o 0 1.2 2.2 f1 f2
run_case -o1.2 -o2.2 f1 f2
run_case -o auto f1 f2
run_case -oauto -a1 f1 f2
run_case -o '' f1 f2
run_case -o 3.1 f1 f2
run_case -o 1 f1 f2
run_case -o 0.1 f1 f2
run_case -o 1.0 f1 f2
run_case -o 1.x f1 f2
run_case -o 1.999999999999999999999999999 f1 f2
run_case --header header1 header2
run_case --hea -a1 header1 header2
run_case --header -v1 header1 header2
run_case --header -o auto header1 header2
run_case --check-order f1 f2
run_case --nocheck-order f1 f2
run_case --check-order unsorted1 unsorted2
run_case --nocheck-order unsorted1 unsorted2
run_case unsorted1 unsorted2
run_case -a1 unsorted1 unsorted2
run_case --check-order --nocheck-order unsorted1 unsorted2
run_case --nocheck-order --check-order unsorted1 unsorted2
run_case blank1 blank2
run_case -a1 blank1 blank2
run_case nonl1 nonl2
run_case -z nul1 nul2
run_case --zero-terminated nul1 nul2
run_case -z -a1 nul1 nul2
run_case empty empty
run_case empty f2
run_case -a2 empty f2
run_case f1 empty
run_case -a1 f1 empty
run_case f1 --ignore-case f2
run_case -a1 -a2 -j3 -e . -o auto auto1 auto2
run_case -12 order-field1 order-field2
run_case order-field1 empty
run_case dir f2
run_case -v1 --check-order -v2 -- '-o0,1.2,2.2'

compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_join" "$@" > /dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" join "$@" > /dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL join /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}

compare_full --help
compare_full --version
compare_full "$fixture/f1" "$fixture/f2"

# GNU linebuffer_delim keeps only a current line and duplicate-key sequence.
# A 32 MiB address-space limit permanently rejects the former whole-file/row
# materialization while leaving both streaming implementations ample room.
"/opt/gnu/coreutils-9.11/bin/seq" -f '%06g left' 0 499999 >"$root/large1"
"/opt/gnu/coreutils-9.11/bin/seq" -f '%06g right' 0 499999 >"$root/large2"
gstatus=0 rstatus=0
(ulimit -v 32768; timeout 90s "$gnu_join" "$root/large1" "$root/large2" \
    >/dev/null 2>"$root/large.gnu") || gstatus=$?
(ulimit -v 32768; timeout 90s "$rbox" join "$root/large1" "$root/large2" \
    >/dev/null 2>"$root/large.rbox") || rstatus=$?
if [[ $gstatus == 0 && $rstatus == 0 ]] && cmp -s "$root/large.gnu" "$root/large.rbox"; then
    pass=$((pass + 1))
else
    echo "FAIL join bounded-stream status=$gstatus/$rstatus"
    sed -n '1,120p' "$root/large.gnu" "$root/large.rbox"
    fail=$((fail + 1))
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-i -z -a1 -a2 -v1 -v2 -11 -12 -21 -22 -j1 -j2 -j3
    -eEMPTY -t: -t, -o0 -o1.2 -o2.2 -o0,1.2,2.2 -oauto
    --ignore-case --check-order --nocheck-order --header --zero-terminated
    --ign --check --noch --hea --zero --help=x --version=x --unknown --)
operands=(f1 f2 colon1 colon2 case1 case2 header1 header2 unsorted1
    unsorted2 blank1 blank2 nonl1 nonl2 nul1 nul2 empty missing - '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU join complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
