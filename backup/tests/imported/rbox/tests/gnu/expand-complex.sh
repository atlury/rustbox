#!/usr/bin/env bash
# GNU Coreutils 9.11 expand option, tab-stop, stream, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "expand-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
oracle=${RBOX_GNU_EXPAND_ORACLE:-/opt/gnu/coreutils-9.11/bin/expand}
iterations=${RBOX_GNU_EXPAND_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && -x $rbox && -x $oracle && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-expand.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
locale_oracle=$oracle
locale_path=/usr/lib/locale
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    printf '#!/bin/bash\nexec %q --library-path %q %q "$@"\n' \
        "$host_loader" "$host_library_path" "$oracle" >"$root/locale-oracle"
    chmod +x "$root/locale-oracle"
    locale_oracle=$root/locale-oracle
    locale_path=$RBOX_GNU_HOST_ROOT/usr/lib/locale
fi
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'a\tb\tc\n\tlead\tinner\n \tspace\tinner\naaa\b\b\bc\td\n' >"$fixture/stdin"
printf 'a\t' >"$fixture/part1"
printf 'b\tc\n' >"$fixture/part2"
printf 'one\ttwo\n' >"$fixture/in1"
printf 'three\tfour\n' >"$fixture/in2"
: >"$fixture/empty"
printf '\377\tä\t\357\273\277x\n' >"$fixture/invalid"
printf 'e\t|ascii\né\t|composed\né\t|decomposed\n　\t|wide\n－\t|wide2\n' >"$fixture/utf8"
printf '\u0600\t|format\n\u0897\t|mark\n\u2630\t|trigram\n\u3164\t|filler\n\U00016ff0\t|vietnamese\n\U0001fa96\t|emoji\n\U0002a6e0\t|unassigned\n\U0003347a\t|unassigned2\n\U000e007f\t|cancel-tag\n' >"$fixture/utf8-pinned-widths"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1; shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=expand RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" RBOX_GNU_SAME_CWD=1 \
        "$runner" expand "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL expand case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case(){ run_input stdin "$@"; }
run_posix()
{
    local input=$1; shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=expand RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        RBOX_GNU_SAME_CWD=1 "$runner" expand "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL expand POSIX case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_full()
{
    local label=$1 input=$2 gs rs
    shift 2
    case_number=$((case_number + 1))
    set +e
    "$oracle" "$@" <"$fixture/$input" >/dev/full 2>"$root/g.err"; gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=expand "$rbox" expand "$@" \
        <"$fixture/$input" >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL expand /dev/full $label case=$case_number status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

run_utf8()
{
    local input=$1; shift
    case_number=$((case_number + 1))
    local gs=0 rs=0
    env -i LC_ALL=C.UTF-8 LOCPATH="$locale_path" TZ=UTC0 PATH=/usr/bin:/bin \
        "$locale_oracle" "$@" <"$fixture/$input" >"$root/g.out" 2>"$root/g.err" || gs=$?
    env -i LC_ALL=C.UTF-8 TZ=UTC0 PATH=/usr/bin:/bin \
        _RBOX_TEST_NATIVE_COREUTILS=expand "$rbox" expand "$@" \
        <"$fixture/$input" >"$root/r.out" 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL expand UTF-8 case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\nstatus GNU=%d Rbox=%d\n' "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
        fail=$((fail + 1))
    fi
}

# Full GNU option table, abbreviations, obsolete numeric options, permutation,
# attached/separate values, `--`, terminal options, and parser diagnostics.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --ini
run_case --tab=3
run_case --help=x
run_case --version=x
run_case --initial=x
run_case --unknown
run_full help empty --help
run_full version empty --version
run_full data stdin --tabs=4
run_case -q
run_case -t
run_case --tabs
run_case -i
run_case -it3
run_case -ti 3
run_case -3
run_case -4 -9
run_case -11
run_case -2 -6
run_case -7
run_case -8
run_case -90
run_case -3,9
run_case -i3
run_case in1 --tabs=3
run_case in1 --help
run_case -- in1 --tabs=3
run_case -- -3
run_posix stdin in1 --tabs=3
run_posix stdin -i in1 -3
run_posix stdin in1 --help

# Complete tab-list grammar, cumulative options, separators, trailing modes,
# initial-only conversion, backspaces, and state crossing file boundaries.
for args in \
    '--tabs=3' '--tabs=3,6,9' \
    '--tabs=' '--tabs=,' '--tabs=/' '--tabs=+' \
    '--tabs=6,9' '-t 2,4,6,10' '--tabs=1,/5' '--tabs=2,/5' \
    '--tabs=1,2,/5' '--tabs=/5' '--tabs=//5' '--tabs=+/5' \
    '--tabs=/,/5' '--tabs=,/5' '--tabs=1 -t/5' '--tab=1,2 -t/5' \
    '--tabs=1,+5' '--tabs=2,+5' '--tabs=1,2,+5' '--tabs=+5' \
    '--tabs=++5' '--tabs=/+5' '--tabs=+,+5' '--tabs=,+5' \
    '--tabs=1 -t+5' '--tab=1,2 -t+5' '-i --tabs=3' \
    '--initial --tabs=8'; do
    read -r -a argv <<<"$args"
    run_case "${argv[@]}"
done
run_case '--tabs=3 6 9'
run_case '--tabs=, 3,6 9'
run_case '--tabs= '
run_input part1 --tabs=4 part1 part2
run_input empty --tabs=4 empty in1 empty in2
run_input empty --tabs=4 missing in1
run_input empty --tabs=4 dir in1
run_input stdin --tabs=4 - -

# Exact tab grammar and filesystem diagnostics.
run_case --tabs=a
run_case --tabs=0
run_case --tabs=3,3
run_case --tabs=3,2
run_case --tabs=/3,6,8
run_case -t/3 -t/6
run_case --tabs=3/
run_case --tabs=3+
run_case --tabs=1,/5,+7
run_case --tabs=1,+5,/7
run_case --tabs=9223372036854775808
run_case --tabs=18446744073709551616
run_case --tabs=$'3\n4'
run_input empty ''
run_input empty missing
run_input empty dir

# Multibyte display widths, combining characters, wide characters, BOM, and
# invalid bytes under musl's UTF-8 locale.
run_utf8 utf8
run_utf8 utf8 --tabs=4
run_utf8 utf8 --initial
run_utf8 invalid
run_utf8 invalid --tabs=4
run_utf8 utf8-pinned-widths --tabs=4

# Seeded repeated/conflicting flags, lists, modifiers, numeric syntax, files,
# option permutation, invalid spellings, and empty operands.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
options=(-i -3 -4 -8 -11 -90 -3,9 -i3 -it4 -t2 -t 4
    --initial --tabs= --tabs=3 --tabs=3,6,9 '--tabs=3 6 9'
    --tabs=1,/5 --tabs=1,+5 --tabs=/5 --tabs=+5
    --tabs=0 --tabs=3,3 --tabs=a --ini --tab=4
    --help --version --help=x --version=x --unknown -q --)
operands=(in1 in2 empty missing dir - '' --tabs=4 -3)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 4; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    rand_below 2
    if ((REPLY)); then
        for ((i=${#argv[@]}-1; i>0; i--)); do
            rand_below $((i+1)); j=$REPLY
            value=${argv[$i]}; argv[$i]=${argv[$j]}; argv[$j]=$value
        done
    fi
    rand_below 2
    if ((REPLY)); then
        run_posix stdin "${argv[@]}"
    else
        run_case "${argv[@]}"
    fi
done

echo "GNU expand complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
