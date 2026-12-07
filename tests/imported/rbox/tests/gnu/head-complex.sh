#!/usr/bin/env bash
# GNU Coreutils 9.11 head option, elision, header, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "head-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/head
iterations=$(printenv RBOX_GNU_HEAD_FUZZ_ITERATIONS 2>/dev/null || printf 200)
seed=$(printenv RBOX_GNU_FUZZ_SEED 2>/dev/null || printf 20260823)
[[ -x $runner && -x $rbox && -x $gnu && -c /dev/full \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-head.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\ntwelve\n' >"$fixture/input"
printf 'a1\na2\na3\na4\na5\n' >"$fixture/a"
printf 'b1\nb2\nb3\n' >"$fixture/b"
printf '0123456789abcdefghijklmnopqrstuvwxyz' >"$fixture/bytes"
printf 'x\0y\0z\0last' >"$fixture/nul"
printf 'unterminated\nsecond\nthird' >"$fixture/no-newline"
printf 'nested\nfile\n' >"$fixture/dir/file"
: >"$fixture/empty"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=head RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" RBOX_GNU_SAME_CWD=1 \
        "$runner" head "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL head case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,320p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input input "$@"; }
run_posix()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=head RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        RBOX_GNU_SAME_CWD=1 "$runner" head "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL head case=%d POSIX input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,320p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_full()
{
    local label=$1 input=$2 gs=0 rs=0
    shift 2
    case_number=$((case_number + 1))
    "$gnu" "$@" <"$fixture/$input" >/dev/full 2>"$root/g.err" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=head "$rbox" head "$@" \
        <"$fixture/$input" >/dev/full 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL head /dev/full=%s case=%d status=%d/%d argv=' \
            "$label" "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}
run_direct()
{
    local label=$1 gs=0 rs=0
    shift
    case_number=$((case_number + 1))
    (ulimit -v 32768; /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$gnu" "$@") >"$root/g.out" 2>"$root/g.err" || gs=$?
    (ulimit -v 32768; _RBOX_TEST_NATIVE_COREUTILS=head \
        /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$rbox" head "$@") >"$root/r.out" 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL head direct=%s case=%d status=%d/%d argv=' \
            "$label" "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.err" "$root/r.err" || true
        cmp -s "$root/g.out" "$root/r.out" || \
            wc -c "$root/g.out" "$root/r.out"
        fail=$((fail + 1))
    fi
}
run_pipe()
{
    local label=$1 gs=0 rs=0
    shift
    case_number=$((case_number + 1))
    printf 'one\ntwo\nthree\nfour\n' | "$gnu" "$@" \
        >"$root/g.out" 2>"$root/g.err" || gs=$?
    printf 'one\ntwo\nthree\nfour\n' | _RBOX_TEST_NATIVE_COREUTILS=head \
        "$rbox" head "$@" >"$root/r.out" 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL head pipe=%s case=%d status=%d/%d argv=' \
            "$label" "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}

# Complete documented/hidden option table, abbreviations, clusters, and errors.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --bytes=5
run_case --byt 5
run_case --lines=2
run_case --lin 2
run_case --quiet a b
run_case --qui a b
run_case --silent a b
run_case --sil a b
run_case --verbose a
run_case --verb a
run_case --zero-terminated -n1 nul
run_case --zero -n1 nul
run_case ---presume-input-pipe -n2
run_case -q a b
run_case -v a
run_case -z -n1 nul
run_case -qvz -n1 nul
run_case -c5
run_case -c 5
run_case -n2
run_case -n 2
run_case --unknown
run_case --help=x
run_case --version=x
run_case --quiet=x
run_case --zero-terminated=x
run_case --bytes
run_case --lines
run_case -c
run_case -n
run_case -x
run_case -qx
run_case -5

# Obsolete first-argument syntax and trailing mode/header/delimiter letters.
run_case -1
run_case -01
run_case -2c
run_case -14c
run_case -2b
run_case -1k
run_case -1m
run_case -2l
run_case -2q a b
run_case -2v a
run_case -1z nul
run_case -2cq
run_case -2kv
run_case -2lz
run_case -2x
run_case a -5
run_case -- -5

# Decimal, binary, saturating, negative, and malformed counts.
run_case -n0
run_case -n+2
run_case -n-0
run_case -n-2
run_case -n2b
run_case -n2K
run_case -n2kB
run_case -n2KiB
run_case -n2M
run_case -n2MB
run_case -n2MiB
run_case -n2G
run_case -n2T
run_case -n2P
run_case -n2E
run_case -n2Z
run_case -n2Y
run_case -n2R
run_case -n2Q
run_case -n2048m
run_case -n18446744073709551616000
run_case -ninvalid
run_case -n-1x
run_case -n1KB
run_case -c0
run_case -c+5
run_case -c-0
run_case -c-5
run_case -c2b
run_case -c2K
run_case -c2kB
run_case -c2KiB
run_case -c2M
run_case -c2MB
run_case -c2MiB
run_case -c18446744073709551616000
run_case -cinvalid
run_case -c-1x

# Positive and tail-eliding line/byte behavior, including unterminated records.
run_case
run_case -n1
run_case -n5
run_case -n10
run_case -n20
run_case -n-1
run_case -n-5
run_case -n-20
run_input no-newline -n1
run_input no-newline -n2
run_input no-newline -n-1
run_input no-newline -n-2
run_input bytes -c1
run_input bytes -c8
run_input bytes -c36
run_input bytes -c80
run_input bytes -c-1
run_input bytes -c-8
run_input bytes -c-36
run_input bytes ---presume-input-pipe -c-8
run_input nul -z -n1
run_input nul -z -n2
run_input nul -z -n-1
run_input nul -z -n-2
run_input nul -z -c5
run_input input -n-1 - -
run_input bytes -c-8 - -
run_pipe positive-lines -n2
run_pipe elide-lines -n-2
run_pipe elide-bytes -c-8
run_pipe presume-lines ---presume-input-pipe -n-2
run_full data input -n2
run_full help empty --help
run_full version empty --version

# Huge elisions on seekable regular files must not size an allocation from NUM.
/opt/gnu/coreutils-9.11/bin/truncate -s 1073741824 "$root/sparse-gib"
run_direct sparse-bytes -c-1Q "$root/sparse-gib"
run_direct sparse-lines -n-1Q "$root/sparse-gib"
/opt/gnu/coreutils-9.11/bin/seq 200000 >"$root/many-lines"
run_direct reverse-lines -n-199990 "$root/many-lines"

# Headers, files, standard input, failures, and GNU/POSIX operand ordering.
run_case a
run_case a b
run_case -q a b
run_case -v a
run_case -v -
run_case a -
run_case - a
run_case - -
run_case a missing b
run_case missing a
run_case dir
run_case empty
run_case -- --help
run_case a -n1
run_case -n1 a
run_posix input a -n1
run_posix input -n1 a
run_posix input a --lines=1
run_posix input --lines=1 a

# Stable randomized option and operand combinations.
state=$seed
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 26
    case $REPLY in
        0) run_case -n1 ;;
        1) run_case -n-2 ;;
        2) run_case -c7 bytes ;;
        3) run_case -c-7 bytes ;;
        4) run_case -z -n2 nul ;;
        5) run_case -z -n-1 nul ;;
        6) run_case -2cq a b ;;
        7) run_case -1kv a ;;
        8) run_case --bytes=2KiB bytes ;;
        9) run_case --lines=-2 no-newline ;;
        10) run_case --quiet --verbose -n2 a b ;;
        11) run_case --verbose --silent -n2 a b ;;
        12) run_case ---presume-input-pipe -c-5 bytes ;;
        13) run_case -n2048m ;;
        14) run_case -c18446744073709551616000 ;;
        15) run_case -ninvalid ;;
        16) run_case a missing b ;;
        17) run_case -- a -n1 ;;
        18) run_posix input a -n1 ;;
        19) run_case -qvz -n1 nul ;;
        20) run_input no-newline -n-1 ;;
        21) run_case -5 ;;
        22) run_case --help ;;
        23) run_case --version ;;
        24) run_case --unknown -n2 ;;
        *) run_case -n0 -c0 ;;
    esac
done

echo "GNU head complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
