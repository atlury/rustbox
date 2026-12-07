#!/usr/bin/env bash
# GNU Coreutils 9.11 paste option, record, delimiter, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "paste-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_bin=/opt/gnu/coreutils-9.11/bin
gnu_paste=$gnu_bin/paste
iterations=${RBOX_GNU_PASTE_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-paste.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'a1\na2\na3\n' >"$fixture/a"
printf 'b1\nb2\n' >"$fixture/b"
printf 'c1\nc2\nc3\nc4\n' >"$fixture/c"
printf 'last-without-newline' >"$fixture/no-newline"
printf 'x1\nx2-no-newline' >"$fixture/mixed"
printf 'u1\0u2\0u3' >"$fixture/nul-a"
printf 'v1\0v2\0' >"$fixture/nul-b"
printf 's1\ns2\ns3\ns4\ns5\n' >"$fixture/stdin"
printf 'q1\0q2\0q3\0q4' >"$fixture/stdin-nul"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=paste RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" "$runner" paste "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL paste case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input stdin "$@"; }
run_posix()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=paste RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        "$runner" paste "$@" >"$root/result" 2>&1; then pass=$((pass + 1));
    else printf 'FAIL paste POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,300p' "$root/result"; fail=$((fail + 1)); fi
}

# Complete option table, abbreviations, clusters, permutation, and failures.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --serial
run_case --ser
run_case --delimiters=,
run_case --del=:
run_case --delimiters '|'
run_case --zero-terminated
run_case --zero
run_case --help=x
run_case --version=x
run_case --serial=x
run_case --zero-terminated=x
run_case --delimiters
run_case --unknown
run_case -q
run_case -d
run_case -s
run_case -z
run_case -sz
run_case -zs
run_case -sd,
run_case -zsd,
run_case -ds,
run_case a -s
run_case a -d, b
run_case -s a b
run_case -- a b
run_case -- --help
run_posix stdin a -s
run_posix stdin a -d, b
run_posix stdin -s a b
run_posix stdin -- a -s
run_case --unknown --help
run_case --help=x --version
run_case -qz --help

# Parallel mode: uneven, empty, final-newline, stdin, and file errors.
run_case a b
run_case a b c
run_case c b a
run_case a empty c
run_case empty a
run_case a empty
run_case empty empty
run_case no-newline b
run_case a no-newline
run_case no-newline mixed
run_case mixed no-newline
run_case a
run_case -
run_case - a
run_case a -
run_case - -
run_case a - b - c
run_case missing a
run_case a missing
run_case a missing b
run_case dir a
run_case a dir b
run_case -- -dash
run_case ''

# Serial mode and repeated standard input.
run_case -s a
run_case -s a b c
run_case -s c b a
run_case -s empty
run_case -s empty a
run_case -s no-newline
run_case -s mixed
run_case -s -
run_case -s - -
run_case -s a - b
run_case -s missing a
run_case -s a missing b
run_case -s dir a

# POSIX and GNU delimiter escapes, cycling, empty slots, and diagnostics.
run_case -d, a b c
run_case -d,: a b c
run_case -dXYZ a b c
run_case -d'' a b c
run_case -d'\0' a b c
run_case -d'\0,' a b c
run_case -d'\n' a b
run_case -d'\t' a b
run_case -d'\\' a b
run_case -d'\b' a b
run_case -d'\f' a b
run_case -d'\r' a b
run_case -d'\v' a b
run_case -d'\q' a b
run_case -d'\' a b
run_case -s -d, a
run_case -s -d,: a
run_case -s -d'\0,' a
run_case -s -d'\n\t' a
run_case -s -d'' a
run_case -d, -d: a b
run_case -d, --delimiters=: a b

# NUL-record mode in parallel and serial forms.
run_input stdin-nul -z
run_input stdin-nul -z -
run_input stdin-nul -z - -
run_input stdin-nul -zs -
run_input stdin-nul -zsd, -
run_input stdin-nul -z -d: nul-a nul-b
run_input stdin-nul -z nul-a nul-b
run_input stdin-nul -zs nul-a nul-b
run_input stdin-nul --zero-terminated --delimiters='\0,' nul-a nul-b
run_input stdin-nul -z no-newline nul-b

# close_stdout and reusable-stream memory boundaries.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_paste" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" paste "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL paste /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full a b

large_input=$root/large-input
printf -v record '%*s' 999 ''
record=${record// /x}
set +o pipefail
"$gnu_bin/yes" "$record" | "$gnu_bin/head" -n 35000 >"$large_input"
set -o pipefail
gstatus=0 rstatus=0
(ulimit -v 24576; LC_ALL=C "$gnu_paste" -s "$large_input" >/dev/null) || gstatus=$?
(ulimit -v 24576; LC_ALL=C "$rbox" paste -s "$large_input" >/dev/null) || rstatus=$?
if [[ $gstatus == 0 && $rstatus == 0 && $("$gnu_bin/stat" -c %s "$large_input") == 35000000 ]]; then
    pass=$((pass + 1))
else
    echo "FAIL paste bounded streaming status=$gstatus/$rstatus"
    fail=$((fail + 1))
fi

# Stable randomized combinations of every flag family and operand behavior.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-s -z -sz -zs -d, -d: -dXYZ -d'' '-d\0,' '-d\n' '-d\t'
    '-d\\' '-d\b' '-d\f' '-d\r' '-d\v' '-d\q' '-d\'
    --serial --zero-terminated --delimiters=, --delimiters=: --delimiters='\0,'
    --ser --zero --del=, --help --version --help=x --version=x
    --serial=x --unknown -q --)
operands=(a b c empty no-newline mixed nul-a nul-b dir missing - '' '-dash'
    '--help' '--serial')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU paste complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
