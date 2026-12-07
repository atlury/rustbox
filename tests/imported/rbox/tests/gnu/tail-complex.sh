#!/usr/bin/env bash
# GNU Coreutils 9.11 tail grammar, finite data, follow events, and seeded fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_tail=${RBOX_GNU_TAIL:-/opt/gnu/coreutils-9.11/bin/tail}
iterations=${RBOX_GNU_TAIL_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_tail && $iterations =~ ^[0-9]+$ \
    && $seed =~ ^[0-9]+$ ]] || exit 2
export RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-1}

root=$(mktemp -d /tmp/rbox-gnu-tail.XXXXXX) || exit 2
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
for ((line = 1; line <= 5000; line++)); do
    printf 'line-%05d payload payload payload\n' "$line"
done >"$fixture/large-lines"
# Exceed Linux's maximum pipe capacity so `head -c` closes while a bounded
# follower is still writing and both implementations observe EPIPE.
dd if=/dev/zero bs=1048576 count=4 2>/dev/null >"$fixture/big"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=tail RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" RBOX_GNU_SAME_CWD=1 \
        "$runner" tail "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL tail case=%d input=%q argv=' "$case_number" "$input"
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
    if RBOX_GNU_NATIVE=tail RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        RBOX_GNU_SAME_CWD=1 "$runner" tail "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL tail case=%d POSIX input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,320p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_bounded()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=tail RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_PREFIX_BYTES=4096 "$runner" tail "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL tail bounded case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,320p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete public and hidden option grammar, abbreviations, clusters, warnings,
# optional arguments, and failures that terminate before follow mode starts.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --bytes=5
run_case --byt 5
run_case --lines=2
run_case --lin 2
run_case --debug
run_case --deb
run_case --quiet a b
run_case --qui a b
run_case --silent a b
run_case --sil a b
run_case --verbose a
run_case --verb a
run_case --zero-terminated -n1 nul
run_case --zero -n1 nul
run_case ---presume-input-pipe -n2
run_case ---disable-inotify -n2
run_case --presume-input-pipe
run_case --disable-inotify
run_case --follow=bad
run_case --follow=
run_case --follow=name --max-unchanged-stats=0 missing
run_case --max-unchanged-stats=0
run_case --max-unchanged-stats=12
run_case --max-unchanged-stats=x
run_case --pid=0
run_case --pid=1
run_case --pid=-1
run_case --pid=999999999999999999999
run_case --retry
run_case --sleep-interval=.01
run_case --sleep-interval=1.23456789
run_case --sleep-interval=x
run_case -q a b
run_case -v a
run_case -z -n1 nul
run_case -qvz -n1 nul
run_case -c5
run_case -c 5
run_case -n2
run_case -n 2
run_case -s.01
run_case -s .01
run_case --unknown
run_case --help=x
run_case --version=x
run_case --quiet=x
run_case --zero-terminated=x
run_case --bytes
run_case --lines
run_case --pid
run_case --sleep-interval
run_case --max-unchanged-stats
run_case -c
run_case -n
run_case -s
run_case -x
run_case -qx

# Obsolete first-argument forms, including start-relative forms and context.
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
run_case +1
run_case +2
run_case +02
run_case +2c
run_case +2b
run_case +1k
run_case +1m
run_case a -5
run_case -- -5

# Scaled, saturating, signed, start-relative, malformed line and byte counts.
for count in 0 +0 +1 +2 -0 -1 -2 2b 2K 2kB 2KiB 2M 2MB 2MiB \
    2G 2T 2P 2E 0Z 0Y 0R 0Q 18446744073709551616000 invalid -1x 1KB; do
    run_case -n"$count"
done
for count in 0 +0 +1 +5 -0 -1 -5 2b 2K 2kB 2KiB 2M 2MB 2MiB \
    0Z 0Y 0R 0Q 18446744073709551616000 invalid -1x 1KB; do
    run_input bytes -c"$count"
done

# Finite line, byte, unterminated, NUL, header, stdin, error, and ordering data.
run_case
for count in 0 1 2 5 10 20 +0 +1 +2 +5 +20; do run_case -n"$count"; done
for count in 0 1 2 8 36 80 +0 +1 +5 +36 +80; do run_input bytes -c"$count"; done
for count in 0 1 2 +0 +1 +2 +3 +4; do run_input no-newline -n"$count"; done
for count in 0 1 2 +0 +1 +2 +3 +4; do run_input nul -z -n"$count"; done
run_input nul -z -c5
# Exercise GNU file_lines, pipe_lines, and pipe_bytes across BUFSIZ boundaries.
for count in 1 2 255 256 257 4095 4096 4097; do
    run_input large-lines -n"$count"
    run_input large-lines ---presume-input-pipe -n"$count"
done
for count in 1 8191 8192 8193 16383 16384 16385; do
    run_input big -c"$count"
    run_input big ---presume-input-pipe -c"$count"
done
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
run_case -n1 dir missing
run_case -n+1 dir missing
run_case -c1 dir missing
run_case -c+1 dir missing
run_case empty
run_case -v
run_case -n0 missing
run_case -c0 dir
run_case -n+1 -n1 a
run_case -c+1 -c1 a
run_case -n1 -c+1 -n1 a
run_case -- --help
run_case a -n1
run_case -n1 a
run_posix input a -n1
run_posix input -n1 a
run_posix input a --lines=1
run_posix input --lines=1 a
run_posix input -n+1 dir missing
run_posix input -n+2 dir missing
run_posix input -c+8 --bytes=+1 -n1k dir -n1 -c-1

# Endless variants are bounded by a large initial payload, forcing both sides
# through the same SIGPIPE path without leaving a follower in the chroot.
run_bounded -f big
run_bounded --follow big
run_bounded --follow=descriptor big
run_bounded --follow=name big
run_bounded -F big
run_bounded -s.01 -f big
run_bounded --debug -f big
run_bounded --debug ---disable-inotify -f big

# Compare asynchronous follow events in identical relative working directories.
run_follow_event()
{
    local event=$1 impl d writer status
    case_number=$((case_number + 1))
    for impl in gnu rbox; do
        d=$root/follow-$case_number/$impl
        mkdir -p "$d"; cd "$d"
        case $event in
            append)
                : >log
                (sleep .12; printf 'one\ntwo\n' >>log; sleep .16) & writer=$!
                ;;
            replace)
                printf 'old-line-long\n' >log
                (sleep .12; printf 'new-line\n' >new; mv new log; sleep .16) & writer=$!
                ;;
            appear)
                (sleep .12; printf 'born-line\n' >log; sleep .16) & writer=$!
                ;;
            truncate)
                printf 'old-line-that-is-much-longer\n' >log
                (sleep .12; : >log; printf 'new\n' >log; sleep .16) & writer=$!
                ;;
        esac
        set +e
        if [[ $impl == gnu ]]; then
            "$gnu_tail" -n0 -s.02 -F --pid="$writer" log >out 2>err
        else
            _RBOX_TEST_NATIVE_COREUTILS=tail \
                "$rbox" tail \
                -n0 -s.02 -F --pid="$writer" log >out 2>err
        fi
        status=$?
        set -e
        wait "$writer" 2>/dev/null || :
        printf '%s\n' "$status" >status
    done
    d=$root/follow-$case_number
    if cmp -s "$d/gnu/status" "$d/rbox/status" && cmp -s "$d/gnu/out" "$d/rbox/out" \
        && cmp -s "$d/gnu/err" "$d/rbox/err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tail follow case=$case_number event=$event"
        diff -u "$d/gnu/status" "$d/rbox/status" || :
        diff -u "$d/gnu/out" "$d/rbox/out" || :
        diff -u "$d/gnu/err" "$d/rbox/err" || :
    fi
}
run_follow_event append
run_follow_event replace
run_follow_event appear
run_follow_event truncate

# Notification mode must retain kernel event order when several operands have
# pending data; operand-order polling produces different headers and bytes.
run_follow_order()
{
    local impl d tail_pid status
    case_number=$((case_number + 1))
    for impl in gnu rbox; do
        d=$root/follow-$case_number/$impl
        mkdir -p "$d"; cd "$d"
        printf 'start\n' >f1; printf 'start\n' >f2
        if [[ $impl == gnu ]]; then
            "$gnu_tail" -s.02 -f f1 f2 >out 2>err & tail_pid=$!
        else
            _RBOX_TEST_NATIVE_COREUTILS=tail \
                "$rbox" tail \
                -s.02 -f f1 f2 >out 2>err & tail_pid=$!
        fi
        sleep .12
        kill -STOP "$tail_pid"
        printf 'second-first\n' >>f2
        printf 'first-second\n' >>f1
        kill -CONT "$tail_pid"
        sleep .12
        kill "$tail_pid"
        set +e; wait "$tail_pid"; status=$?; set -e
        printf '%s\n' "$status" >status
    done
    d=$root/follow-$case_number
    if cmp -s "$d/gnu/status" "$d/rbox/status" && cmp -s "$d/gnu/out" "$d/rbox/out" \
        && cmp -s "$d/gnu/err" "$d/rbox/err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tail follow case=$case_number event=event-order"
        diff -u "$d/gnu/status" "$d/rbox/status" || :
        diff -u "$d/gnu/out" "$d/rbox/out" || :
        diff -u "$d/gnu/err" "$d/rbox/err" || :
    fi
}
run_follow_order

# Seeded grammar combinations cover every option family and complex ordering.
state=$seed
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 32
    case $REPLY in
        0) run_case -n1 ;; 1) run_case -n+2 ;; 2) run_input bytes -c7 ;;
        3) run_input bytes -c+7 ;; 4) run_input nul -z -n2 ;;
        5) run_input nul -z -n+2 ;; 6) run_case -2cq a b ;; 7) run_case -1kv a ;;
        8) run_input bytes --bytes=2KiB ;; 9) run_input no-newline --lines=+2 ;;
        10) run_case --quiet --verbose -n2 a b ;;
        11) run_case --verbose --silent -n2 a b ;;
        12) run_input bytes ---presume-input-pipe -c5 ;;
        13) run_case -n2048m ;; 14) run_case -c18446744073709551616000 ;;
        15) run_case -ninvalid ;; 16) run_case a missing b ;;
        17) run_case -- a -n1 ;; 18) run_posix input a -n1 ;;
        19) run_case -qvz -n1 nul ;; 20) run_input no-newline -n+2 ;;
        21) run_case +5 ;; 22) run_case --help ;; 23) run_case --version ;;
        24) run_case --unknown -n2 ;; 25) run_case --retry ;;
        26) run_case --pid=0 ;; 27) run_case --sleep-interval=.000001 ;;
        28) run_case --max-unchanged-stats=0 ;;
        29) run_case --follow=bad ;; 30) run_case -n0 -c0 ;;
        *) run_case --debug -n2 ;;
    esac
done

echo "GNU tail complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
