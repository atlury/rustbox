#!/usr/bin/env bash
# GNU Coreutils 9.11 nl option, section, operand, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "nl-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_bin=/opt/gnu/coreutils-9.11/bin
gnu_nl=$gnu_bin/nl
iterations=${RBOX_GNU_NL_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-nl.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'alpha\n\nbravo\ncharlie 123\n\n\ndelta\n' >"$fixture/input"
printf '\\:\\:\\:\nhead one\nhead two\n\\:\\:\nbody one\n\nbody two\n\\:\nfoot one\n' >"$fixture/sections"
printf 'apple\npear 12\nbanana\n42 melon\n' >"$fixture/patterns"
printf 'first\n' >"$fixture/a"
printf 'second\n' >"$fixture/b"
printf 'nested\n' >"$fixture/dir/file"
printf 'last line without newline' >"$fixture/no-newline"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=nl RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" "$runner" nl "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL nl case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input input "$@"; }

# Complete option table, long abbreviations, clusters, and parser failures.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case --n
run_case -q
run_case -b
run_case -d
run_case -f
run_case -h
run_case -i
run_case -l
run_case -n
run_case -s
run_case -v
run_case -w
run_case -p
run_case -p -ba -ha -fa
run_case -pbat
run_case -w3 -s: -v7 -i2 -ba
run_case -w3s:
run_case --body-numbering=a
run_case --body=a
run_case --header-numbering=a
run_case --hea=a
run_case --footer-numbering=a
run_case --foo=a
run_case --starting-line-number=-4
run_case --start=8
run_case --line-increment=-3
run_case --line=4
run_case --no-renumber
run_case --no-r
run_case --join-blank-lines=2
run_case --join=3
run_case --number-separator='::'
run_case --number-sep=''
run_case --number-width=3
run_case --number-w=9
run_case --number-format=ln
run_case --number-f=rz
run_case --section-delimiter='@#'
run_case --section='x'

# Numbering styles, formats, widths, separators, and numeric boundaries.
run_case -ba
run_case -bt
run_case -bn
run_input patterns '-bp^[[:alpha:]]'
run_input patterns '-bp[0-9][0-9]'
run_input patterns '-bp\(apple\|banana\)'
run_input patterns -bp
run_case -bx
run_case '-bp['
run_case -hna -fno
run_case -nln
run_case -nrn
run_case -nrz
run_case -nx
run_case -w1
run_case -w20
run_case -w0
run_case -w-1
run_input empty -w2147483647
run_case -w2147483648
run_case -w999999999999999999999
run_case -s''
run_case -s'%n'
run_case -s' space '
run_case -v0
run_case -v-8
run_case -v9223372036854775807
run_case -v9223372036854775808
run_case -vwat
run_case -i0
run_case -i-2
run_case -i9223372036854775807
run_case -i-9223372036854775808
run_case -i-9223372036854775809
run_case -l0
run_case -l1
run_case -l2
run_case -l4
run_case -l-1
run_case -l9223372036854775808
run_case -lwat

# Logical page transitions, delimiter extensions, and reset behavior.
run_input sections -ha -ba -fa
run_input sections -p -ha -ba -fa
run_input sections -hn -bt -fn
run_input sections -ha -bn -fa -v10 -i5
run_input sections -d'' -ba
run_input sections -d'\:' -ha -ba -fa
run_input sections --section-delimiter='\:' -ha -ba -fa
run_input sections -d'foo' -ha -ba -fa
run_input sections -dx -ha -ba -fa
run_input sections -p -w2 -s'|' -nrz -ha -ba -fa
run_input input -ba -l2
run_input input -ba -l3
run_input input -bt -l3
run_input no-newline -ba
run_input empty -ba

# Operand permutation, stdin, repeated stdin, missing paths, and directories.
run_case a
run_case a b
run_case a missing b
run_case missing
run_case dir
run_case empty
run_case -
run_case - -
run_case a - b
run_case a --number-format=rz b
run_case --number-format=rz a b
run_case -- a b
run_case -- --help
run_case -ba -- -
run_input no-newline a - b

# Deferred signed overflow and reset-at-section behavior.
run_input empty -v9223372036854775807
run_input sections -v9223372036854775807 -ha -ba -fa
run_input sections -p -v9223372036854775807 -ha -ba -fa
run_input input -v9223372036854775807 -i-9223372036854775808 -ba
run_input input -v-9223372036854775808 -i-1 -ba

# close_stdout and streaming-memory boundaries.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_nl" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" nl "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL nl /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full -ba "$fixture/input"

large_input=$root/large-input
record=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
set +o pipefail
"$gnu_bin/yes" "$record" | "$gnu_bin/head" -n 500000 >"$large_input"
set -o pipefail
gstatus=0 rstatus=0
(ulimit -v 24576; LC_ALL=C "$gnu_nl" "$large_input" >/dev/null) || gstatus=$?
(ulimit -v 24576; LC_ALL=C "$rbox" nl "$large_input" >/dev/null) || rstatus=$?
if [[ $gstatus == 0 && $rstatus == 0 && $("$gnu_bin/stat" -c %s "$large_input") == 31500000 ]]; then
    pass=$((pass + 1))
else
    echo "FAIL nl bounded streaming status=$gstatus/$rstatus"
    fail=$((fail + 1))
fi

# Stable random combinations of all flags, values, and operands.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-p -ba -bt -bn '-bp^[a-z]' -ha -hn -fa -fn -v0 -v-3 -v9
    -i0 -i-2 -i4 -l0 -l1 -l3 -s: -s'' -w1 -w4 -nln -nrn -nrz
    '-d\:' -dx -d'' --body-numbering=a --header-numbering=t
    --footer-numbering=n --starting-line-number=7 --line-increment=3
    --no-renumber --join-blank-lines=2 --number-separator='::'
    --number-width=5 --number-format=rz --section-delimiter=foo
    --help --version --help=x --unknown --n --)
operands=(a b patterns sections no-newline empty missing dir - --help '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU nl complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
