#!/usr/bin/env bash
# GNU Coreutils 9.11 ls/dir/vdir option, behavior, and seeded flag fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "ls-complex: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
iterations=${RBOX_GNU_LS_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
root=$(mktemp -d /tmp/rbox-gnu-ls.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir/sub" "$fixture/empty-dir" "$fixture/sticky" "$fixture/weird"
printf 'alpha\n' >"$fixture/a"
printf 'BETA payload\n' >"$fixture/B"
printf '012345678901234567890123456789\n' >"$fixture/large.bin"
printf 'nested\n' >"$fixture/dir/file.txt"
printf 'deep\n' >"$fixture/dir/sub/deep"
printf 'hidden\n' >"$fixture/.hidden"
printf 'backup\n' >"$fixture/backup~"
printf 'space\n' >"$fixture/weird/space name"
printf 'quote\n' >"$fixture/weird/quote'file"
printf 'control\n' >"$fixture/weird/"$'line\nbreak'
printf '#!/bin/sh\nexit 0\n' >"$fixture/run"
chmod 0755 "$fixture/run"
chmod 1777 "$fixture/sticky"
ln "$fixture/a" "$fixture/a-hard"
ln -s a "$fixture/link-a"
ln -s missing "$fixture/dangling"
ln -s dir "$fixture/link-dir"
mkfifo "$fixture/pipe"
/opt/gnu/coreutils-9.11/bin/touch -d '2001-02-03 04:05:06.123456789 UTC' "$fixture/a"
/opt/gnu/coreutils-9.11/bin/touch -d '2002-03-04 05:06:07.987654321 UTC' "$fixture/B"
# Keep same-cwd access-time comparisons read-only under relatime: GNU runs
# first, so stale atimes would otherwise be refreshed before Rbox observes
# them.  Future atimes survive the runner's cp -a; retain distinct values for
# a and B so access-time sorting still has non-tied fixtures.
find "$fixture" -exec /opt/gnu/coreutils-9.11/bin/touch -a -h \
    -d '2030-01-02 03:04:05.123456789 UTC' '{}' +
/opt/gnu/coreutils-9.11/bin/touch -a -d '2031-02-03 04:05:06.234567891 UTC' "$fixture/a"
/opt/gnu/coreutils-9.11/bin/touch -a -d '2032-03-04 05:06:07.345678912 UTC' "$fixture/B"

pass=0 fail=0 cases=0
run_case()
{
    local command=$1; shift
    cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
        "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL %s case=%d argv=' "$command" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
    fi
}
run_same()
{
    local command=$1; shift
    cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_SAME_CWD=1 "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL %s same-cwd case=%d argv=' "$command" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
    fi
}
run_posix()
{
    local command=$1; shift
    cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_POSIXLY_CORRECT=1 "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL %s POSIX case=%d argv=' "$command" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
    fi
}
run_posix_same()
{
    local command=$1; shift
    cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=all RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_SAME_CWD=1 RBOX_GNU_POSIXLY_CORRECT=1 \
        "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL %s POSIX same-cwd case=%d argv=' "$command" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
    fi
}

# Complete option surface and interactions for the shared listing engine.
run_case ls --help; run_case ls --version; run_case ls --he; run_case ls --ver
run_case dir --help; run_case dir --version; run_case vdir --help; run_case vdir --version
run_case ls --unknown; run_case dir --color=bad; run_case vdir --sort=bad
run_case ls -1; run_case dir; run_case vdir
run_case ls -a1; run_case ls -A1; run_case ls -AB1; run_case ls -f
run_case ls -l; run_case ls -g; run_case ls -o; run_case ls -n
run_case ls -lG; run_case ls -l --author; run_case ls -lZ
run_case ls -lh; run_case ls -l --si; run_case ls -l --block-size=3K
run_case ls -s; run_case ls -sk; run_case ls --size --block-size=512
run_same ls -i1; run_same ls -si1
run_case ls -F1; run_case ls --classify=always -1
run_case ls --classify=never -1; run_case ls --file-type -1
run_case ls -p1; run_case ls --indicator-style=slash -1
run_case ls --indicator-style=file-type -1; run_case ls --indicator-style=none -1
run_case ls -b1 weird; run_case ls -q1 weird; run_case ls -Q1 weird; run_case ls -N1 weird
run_case ls --quoting-style=literal -1 weird; run_case ls --quoting-style=shell -1 weird
run_case ls --quoting-style=shell-always -1 weird
run_case ls --quoting-style=shell-escape -1 weird
run_case ls --quoting-style=shell-escape-always -1 weird
run_case ls --quoting-style=c -1 weird; run_case ls --quoting-style=escape -1 weird
run_case ls --quoting-style=locale -1 weird; run_case ls --quoting-style=clocale -1 weird
run_case ls --hide-control-chars -1 weird; run_case ls --show-control-chars -1 weird
run_case ls -C -w20; run_case ls -x -w20; run_case ls -m -w20; run_case ls -m -w80
run_case ls --format=vertical --width=23; run_case ls --format=horizontal --width=23
run_case ls --format=commas --width=23; run_case ls --format=long
run_case ls -T0 -C -w24; run_case ls --tabsize=1 -x --width=24
run_posix_same ls --time=atime . -Q dir --time=birth
run_case ls -r1; run_case ls -S1; run_same ls -t1; run_case ls -X1
run_case ls -v1; run_case ls --sort=width -1; run_case ls --sort=none -1
run_case ls --group-directories-first -1; run_case ls -Sr1
run_same ls -u1; run_same ls -c1; run_same ls --time=mtime -1
run_same ls --time=access -1; run_same ls --time=status -1
run_same ls --time=birth -1; run_same ls -l --time=birth --full-time
run_same ls -l --time-style=full-iso; run_same ls -l --time-style=long-iso
run_same ls -l --time-style=iso; run_same ls -l --time-style=locale
run_same ls -l --time-style='+%Y-%m-%d %H:%M:%S.%N %z'
run_case ls -d . dir link-dir; run_case ls -Hld link-a link-dir
run_case ls -Lld link-a link-dir; run_case ls --dereference-command-line -ld link-a
run_case ls --dereference-command-line-symlink-to-dir link-dir
run_case ls -R dir; run_case ls -RL dir; run_case ls -R --ignore='*.txt' dir
run_case ls -B1; run_case ls -I'*.txt' -R dir; run_case ls --ignore='a*' -1
run_case ls --hide='B*' -1; run_case ls --hide='B*' -a1
run_case ls --color=always -1; run_case ls --color=never -1
run_same ls --hyperlink=always -1; run_case ls --hyperlink=never -1
run_same ls -lD; run_case ls --zero; run_case ls -l --zero
run_case ls --dired --zero; run_case ls -w-1; run_case ls -Tbad
run_case ls --block-size=bad; run_case ls --time-style=bad -l
run_case ls --quoting-style=bad; run_case ls --indicator-style=bad
run_case ls missing a; run_case ls -- -dash; run_posix ls a --help

# Alias parsing and behavior beyond their distinct defaults/help text.
for command in dir vdir; do
    run_case "$command" -aF --color=always --width=25
    run_case "$command" --dired
    run_same "$command" -l --time-style=full-iso --sort=time -r
    run_case "$command" -R --ignore='*.txt' dir
    run_case "$command" --zero -1
    run_same "$command" -i --hyperlink=always -1
done

# Seeded grammar-aware combinations. Every documented option appears above;
# this phase exercises precedence, repetition, permutation, and operands.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
options=(-a -A -B -b -C -c -d -F -f -G -g -h -H -k -L -l -m -N -n -o
    -p -q -Q -r -R -s -S -t -U -u -v -x -X -Z -1
    --author --color=always --color=never --classify=always --file-type
    --format=vertical --format=horizontal --format=commas --format=long
    --full-time --group-directories-first --human-readable --si
    --dereference-command-line --dereference-command-line-symlink-to-dir
    --hide='*.txt' --ignore='a*' --ignore-backups --inode --kibibytes
    --numeric-uid-gid --literal --hide-control-chars --show-control-chars
    --quote-name --quoting-style=shell-escape --recursive --reverse --size
    --sort=name --sort=size --sort=time --sort=version --sort=extension
    --sort=width --time=atime --time=ctime --time=mtime --time=birth
    --time-style=full-iso --time-style=long-iso --time-style=iso
    --tabsize=1 --tabsize=8 --width=20 --width=80 --block-size=1K
    --indicator-style=none --indicator-style=slash --hyperlink=never --zero)
operands=(. a B large.bin dir empty-dir link-a link-dir dangling pipe missing)
commands=(ls dir vdir)
for ((round=0; round<iterations; round++)); do
    rand_below "${#commands[@]}"; command=${commands[$REPLY]}
    rand_below 7; count=$((REPLY + 1)); argv=()
    for ((index=0; index<count; index++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 3; operand_count=$((REPLY + 1))
    for ((index=0; index<operand_count; index++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    # ls is read-only, so use one copied fixture for both programs.  This
    # preserves inode numbers, birth times, and directory iteration order.
    if ((round % 7 == 0)); then run_posix_same "$command" "${argv[@]}"
    else run_same "$command" "${argv[@]}"; fi
done
printf 'ls/dir/vdir complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
