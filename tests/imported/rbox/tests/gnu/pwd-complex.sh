#!/usr/bin/env bash
# GNU Coreutils 9.11 pwd parser, logical-name, robust-getcwd, and argv suite.
# Copyright (C) 1994-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "pwd-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
manifest=${RBOX_GNU_MANIFEST:-/root/rbox/tests/gnu/coreutils-9.11.tsv}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_PWD:-$gnu_prefix/bin/pwd}
gnu_build=${RBOX_GNU_BUILD:-/opt/src/coreutils-9.11/src}
iterations=${RBOX_GNU_PWD_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
[[ -x $runner && -x $rbox && -x $gnu ]] || exit 2
command -v strace >/dev/null || { echo "pwd-complex: strace is required for robust_getcwd proof" >&2; exit 2; }
root=$(mktemp -d /tmp/rbox-gnu-pwd.XXXXXX)
cross_root=$(mktemp -d /dev/shm/rbox-gnu-pwd.XXXXXX)
trap 'rm -rf "$root" "$cross_root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_SAME_CWD=1 \
        RBOX_GNU_LOGICAL_CWD=1 RBOX_GNU_MANIFEST="$manifest" \
        RBOX_GNU_PREFIX="$gnu_prefix" RBOX_GNU_BUILD="$gnu_build" \
        RBOX_GNU_RBOX="$rbox" RBOX_GNU_POSIXLY_CORRECT=$posix \
        "$runner" pwd "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL pwd case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; echo; sed -n '1,140p' "$root/result"
    fi
}

for posix in 0 1; do
    run_case "$posix"
    run_case "$posix" -L
    run_case "$posix" -P
    run_case "$posix" -LP
    run_case "$posix" -PL
    run_case "$posix" -LLPPPL
    run_case "$posix" --logical
    run_case "$posix" --l
    run_case "$posix" --log
    run_case "$posix" --physical
    run_case "$posix" --p
    run_case "$posix" --phy
    run_case "$posix" operand --logical second
    run_case "$posix" operand --physical second
    run_case "$posix" -- operand -L --logical
    run_case "$posix" -
    run_case "$posix" --help
    run_case "$posix" --version
    run_case "$posix" --h
    run_case "$posix" --v
    run_case "$posix" --logical=x
    run_case "$posix" --physical=x
    run_case "$posix" --help=x
    run_case "$posix" --version=x
    run_case "$posix" --unknown
    run_case "$posix" -x
    run_case "$posix" -LPx
done

# Exercise logical_getcwd's exact strstr("/.") acceptance state.  In
# particular, .hidden and ..hidden are names, while . and .. components make
# GNU silently fall back to the physical path.
mkdir -p "$root/logical/real/.hidden/..hidden"
ln -s real/.hidden/..hidden "$root/logical/link"
mkdir "$root/gnu-bin" "$root/rbox-bin"
ln -s "$gnu" "$root/gnu-bin/pwd"
ln -s "$rbox" "$root/rbox-bin/pwd"
cd "$root/logical/link"
physical=$($gnu -P)
for logical_pwd in \
    "$root/logical/link" \
    "$root/logical//link" \
    "$root/logical/real/.hidden/..hidden" \
    "$root/logical/link/." \
    "$root/logical/real/../link" \
    bogus; do
    cases=$((cases + 1))
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C PWD="$logical_pwd" pwd -L \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    env -i PATH="$root/rbox-bin:/usr/bin:/bin" LC_ALL=C PWD="$logical_pwd" pwd -L \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL pwd logical PWD=%q physical=%q status=%s/%s\n' \
            "$logical_pwd" "$physical" "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# Disable the getcwd syscall so both binaries must execute pwd.c's
# directory-walking fallback.  Repeat below and above PATH_MAX.
compare_faulted_getcwd() {
    cases=$((cases + 1))
    set +e
    strace -qq -o /dev/null -e trace=getcwd -e fault=getcwd:error=ENOSYS \
        "$gnu" >"$root/g.out" 2>"$root/g.err"; gs=$?
    strace -qq -o /dev/null -e trace=getcwd -e fault=getcwd:error=ENOSYS \
        "$rbox" pwd >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL pwd forced-getcwd status=$gs/$rs"
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
    fi
}
compare_faulted_getcwd
cd /
compare_faulted_getcwd
mkdir -p "$cross_root/a/b/c"
cd "$cross_root/a/b/c"
# Walking from this tmpfs into /dev crosses st_dev and therefore forces the
# lstat branch in find_dir_entry instead of trusting dirent.d_ino alone.
compare_faulted_getcwd
mkdir "$root/deep"
cd "$root/deep"
component=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz
for ((level = 0; level < 140; level++)); do
    mkdir "$component"
    cd "$component" 2>/dev/null
done
compare_faulted_getcwd

# close_stdout is observable on help and version output failures.
for argument in --help --version; do
    cases=$((cases + 1)); set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C pwd "$argument" \
        >/dev/full 2>"$root/g.err"; gs=$?
    env -i PATH="$root/rbox-bin:/usr/bin:/bin" LC_ALL=C pwd "$argument" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL pwd /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

cd /tmp
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(-L -P -LL -PP -LP -PL -LLPPPL -LPx -xLP --logical --l --log
    --physical --p --phy --logical=x --physical=x --help --version --help=x
    --version=x --unknown -x -xy -- - '' operand second '-L' '--logical'
    'a b' $'a\nb')
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 9; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'pwd complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
