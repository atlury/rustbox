#!/usr/bin/env bash
# GNU Coreutils 9.11 fold option, width, Unicode, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ -f /etc/apk/repositories ]] || {
    echo "fold-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/fold
locale_path=${RBOX_GNU_LOCPATH:-${RBOX_GNU_HOST_ROOT:-/host}/usr/lib/locale}
iterations=$(printenv RBOX_GNU_FOLD_FUZZ_ITERATIONS 2>/dev/null || printf 200)
seed=$(printenv RBOX_GNU_FUZZ_SEED 2>/dev/null || printf 20260823)
[[ -x $runner && -x $rbox && -x $gnu && -d $locale_path && -c /dev/full \
    && $iterations =~ ^[0-9]+$ \
    && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-fold.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'abcdefghijklmnopqrstuvwxyz\none two three four five six seven\nshort\n' >"$fixture/input"
printf 'abcdefghij klmnopqrst uvwxyz\nalpha beta gamma delta\n' >"$fixture/a"
printf 'one two three four five six seven eight\n' >"$fixture/spaces"
printf 'ab\tcd\tef\n1234\t5678\n' >"$fixture/tabs"
printf 'abcd\b\bXY\r123456789\n' >"$fixture/control"
printf 'abc\0def\0ghi\n' >"$fixture/nul"
printf 'unterminated line with words' >"$fixture/no-newline"
printf '\303\251\303\251\303\251\n\357\275\205\357\275\205\n' >"$fixture/utf8"
printf 'e\314\201e\314\201e\314\201\n' >"$fixture/combining"
printf '\342\200\213\342\200\213\342\200\213abc\n' >"$fixture/zero-width"
printf 'abcdefgh\342\200\202ijklmnop\nabcdefgh\302\240ijklmnop\n' >"$fixture/unicode-spaces"
printf '\303x\377z\n' >"$fixture/bad-utf8"
printf '\360\237\230\200x\342\200\213y\n' >"$fixture/wide-zero"
printf 'abc\342\202' >"$fixture/incomplete-utf8"
for ((byte=0; byte<32766; byte++)); do printf a; done >"$fixture/decoder-boundary"
printf '\360\237\230\200z\n' >>"$fixture/decoder-boundary"
printf 'nested file words here\n' >"$fixture/dir/file"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=fold RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" RBOX_GNU_SAME_CWD=1 \
        "$runner" fold "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL fold case=%d locale=C input=%q argv=' \
            "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input input "$@"; }
run_posix()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=fold RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        RBOX_GNU_SAME_CWD=1 "$runner" fold "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL fold case=%d locale=C POSIX input=%q argv=' \
            "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_utf8()
{
    local input=$1
    shift
    local case_dir="$root/locale-$case_number"
    case_number=$((case_number + 1))
    mkdir "$case_dir"
    local gnu_status=0 rbox_status=0
    (
        cd "$fixture"
        env -i HOME=/tmp PATH=/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin \
            LOCPATH="$locale_path" LC_ALL=C.UTF-8 TZ=UTC0 \
            "$gnu" "$@" <"$fixture/$input"
    ) >"$case_dir/gnu.stdout" 2>"$case_dir/gnu.stderr" || gnu_status=$?
    (
        cd "$fixture"
        env -i HOME=/tmp PATH=/usr/bin:/bin LOCPATH="$locale_path" \
            LC_ALL=C.UTF-8 TZ=UTC0 \
            _RBOX_TEST_NATIVE_COREUTILS=fold "$rbox" fold "$@" \
            <"$fixture/$input"
    ) >"$case_dir/rbox.stdout" 2>"$case_dir/rbox.stderr" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$case_dir/gnu.stdout" "$case_dir/rbox.stdout" \
        && cmp -s "$case_dir/gnu.stderr" "$case_dir/rbox.stderr"; then
        pass=$((pass + 1))
    else
        printf 'FAIL fold case=%d locale=C.UTF-8 input=%q argv=' \
            "$case_number" "$input"
        printf ' %q' "$@"; printf '\nstatuses GNU=%d Rbox=%d\n' \
            "$gnu_status" "$rbox_status"
        wc -c "$case_dir"/*.stdout "$case_dir"/*.stderr
        od -An -tx1 -N256 "$case_dir/gnu.stdout"
        od -An -tx1 -N256 "$case_dir/rbox.stdout"
        od -An -tx1 -N256 "$case_dir/gnu.stderr"
        od -An -tx1 -N256 "$case_dir/rbox.stderr"
        fail=$((fail + 1))
    fi
}
run_full()
{
    local label=$1 input=$2 gs=0 rs=0
    shift 2
    case_number=$((case_number + 1))
    "$gnu" "$@" <"$fixture/$input" >/dev/full 2>"$root/g.err" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=fold "$rbox" fold "$@" \
        <"$fixture/$input" >/dev/full 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL fold /dev/full=%s case=%d status=%d/%d argv=' \
            "$label" "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}
run_bounded()
{
    local label=$1 input=$2 gs=0 rs=0
    case_number=$((case_number + 1))
    (ulimit -v 32768; LOCPATH="$locale_path" LC_ALL=C.UTF-8 \
        /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$gnu" -w1 "$input" >/dev/null) 2>"$root/g.err" || gs=$?
    (ulimit -v 32768; LOCPATH="$locale_path" LC_ALL=C.UTF-8 \
        _RBOX_TEST_NATIVE_COREUTILS=fold \
        /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$rbox" fold -w1 "$input" >/dev/null) 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL fold bounded=%s case=%d status=%d/%d\n' \
            "$label" "$case_number" "$gs" "$rs"
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}

# Complete option table, long abbreviations, short clusters, and errors.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --bytes -w8
run_case --byt -w8
run_case --characters -w8
run_case --char -w8
run_case --spaces -w8
run_case --spa -w8
run_case --width=8
run_case --wid 8
run_case -b -w8
run_case -c -w8
run_case -s -w8
run_case -bc -w8
run_case -cb -w8
run_case -bsw8
run_case -csw8
run_case -w8
run_case -w 8
run_case --unknown
run_case --help=x
run_case --version=x
run_case --bytes=x
run_case --characters=x
run_case --spaces=x
run_case --width
run_case -w
run_case -q
run_case -bq

# Obsolete numeric widths, range checking, permutation, POSIX, and --.
run_case -1
run_case -01
run_case -2
run_case -8
run_case -10
run_case -80
run_case -2500
run_case -b10
run_case -c10
run_case -s10
run_case -1 -2
run_case -10x
run_case -0
run_case -00
run_case -w0
run_case --width=0
run_case -w-1
run_case -w1x
run_case -w18446744073709551606
run_case -w18446744073709551607
run_case a -w5
run_case -w5 a
run_case -- -w5
run_case a -- -w5
run_posix input a -w5
run_posix input -w5 a
run_posix input --width=5 a
run_posix input a --width=5

# Byte, character, column, blank, newline, and control-character behavior.
run_case
run_case -w1
run_case -w2
run_case -w5
run_case -w79
run_case -w80
run_case -w81
run_input spaces -w8
run_input spaces -s -w8
run_input spaces -bs -w8
run_input spaces -cs -w8
run_input spaces --spaces --width=12
run_input tabs -w4
run_input tabs -w8
run_input tabs -b -w4
run_input tabs -c -w4
run_input tabs -s -w5
run_input control -w3
run_input control -b -w3
run_input control -c -w3
run_input nul -w3
run_input nul -b -w3
run_input nul -c -w3
run_input no-newline -w5
run_input empty -w5
run_full data input -w5
run_full help empty --help
run_full version empty --version

# Files, repeated standard input, continuation after errors, and directories.
run_case a
run_case a spaces
run_case spaces a
run_case -
run_case - -
run_case a - spaces
run_case missing
run_case a missing spaces
run_case dir
run_case empty
run_case -- --help

# UTF-8 characters, display width, combining marks, separators, and invalid bytes.
run_utf8 utf8 -w2
run_utf8 utf8 -b -w2
run_utf8 utf8 -c -w2
run_utf8 utf8 -s -w2
run_utf8 combining -w2
run_utf8 combining -b -w2
run_utf8 combining -c -w2
run_utf8 zero-width -w1
run_utf8 zero-width -c -w1
run_utf8 unicode-spaces -s -w8
run_utf8 unicode-spaces -b -s -w8
run_utf8 unicode-spaces -c -s -w8
run_utf8 bad-utf8 -w2
run_utf8 bad-utf8 -b -w2
run_utf8 bad-utf8 -c -w2
run_utf8 wide-zero -w1
run_utf8 wide-zero -b -w3
run_utf8 wide-zero -c -w1
run_utf8 incomplete-utf8 -w2
run_utf8 incomplete-utf8 -b -w2
run_utf8 incomplete-utf8 -c -w2
run_utf8 decoder-boundary -w79
run_utf8 decoder-boundary -b -w79
run_utf8 decoder-boundary -c -w79

# The static line/input buffers must remain bounded for zero-width input.
# Stream U+0301 pairs without materializing decoded characters in the shell.
set +o pipefail
/opt/gnu/coreutils-9.11/bin/yes "$(printf '\314\201')" \
    | /opt/gnu/coreutils-9.11/bin/tr -d '\n' \
    | /opt/gnu/coreutils-9.11/bin/head -c 12582912 \
    >"$root/combining-large"
set -o pipefail
run_bounded combining "$root/combining-large"

# Stable randomized option and operand combinations.
state=$seed
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 24
    case $REPLY in
        0) run_case -b -s -w7 ;;
        1) run_case -c -s -w7 ;;
        2) run_case --bytes --width=12 a ;;
        3) run_case --characters --spaces --width=9 spaces ;;
        4) run_case -bsw5 tabs ;;
        5) run_case -csw5 control ;;
        6) run_case -5 -b a ;;
        7) run_case -b10 -s ;;
        8) run_case -1 -20 ;;
        9) run_case -w0 ;;
        10) run_case -w1x ;;
        11) run_case --width=18446744073709551607 ;;
        12) run_case a missing spaces ;;
        13) run_case -- a --width=5 ;;
        14) run_posix input a --width=5 ;;
        15) run_utf8 utf8 -w3 ;;
        16) run_utf8 utf8 -b -w3 ;;
        17) run_utf8 combining -c -w2 ;;
        18) run_utf8 unicode-spaces -s -w10 ;;
        19) run_input no-newline -s -w6 ;;
        20) run_input nul -c -w2 ;;
        21) run_case --help ;;
        22) run_case --version ;;
        *) run_case --unknown -w5 ;;
    esac
done

echo "GNU fold complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
