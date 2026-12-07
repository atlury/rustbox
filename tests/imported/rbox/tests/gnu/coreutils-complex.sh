#!/usr/bin/env bash
# GNU Coreutils 9.11 SINGLE_BINARY dispatcher, argv, parser, and fuzz suite.
# Copyright (C) 2014-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin
in_chroot=0
[[ -f /etc/apk/repositories ]] && in_chroot=1
if (( ! in_chroot )) && [[ ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "coreutils-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
fi
[[ -r /proc/self/comm ]] || { echo "coreutils-complex: mounted /proc required" >&2; exit 2; }
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
if (( in_chroot )); then default_rbox=/src/target/release/rbox; else default_rbox=$repo_root/target/release/rbox; fi
rbox=${RBOX_GNU_RBOX:-$default_rbox}
gnu=${RBOX_GNU_SINGLE_BUILD:-/opt/build/coreutils-9.11-single}/src/coreutils
gnu_library_path=${RBOX_GNU_SINGLE_LIBRARY_PATH:-/opt/gnu-single-libs}
iterations=${RBOX_GNU_COREUTILS_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-coreutils.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin" "$root/rbox-bin"
for name in coreutils sample-coreutils blah echo; do
    ln -s "$gnu" "$root/gnu-bin/$name"
    ln -s "$rbox" "$root/rbox-bin/$name"
done
pass=0 fail=0 cases=0

run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    local posix_assignment=()
    [[ $posix == 1 ]] && posix_assignment=(POSIXLY_CORRECT=1)
    set +e
    env -i HOME=/tmp PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C TZ=UTC0 \
        LD_LIBRARY_PATH="$gnu_library_path" \
        "${posix_assignment[@]}" coreutils "$@" \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    env -i HOME=/tmp PATH="$root/rbox-bin:/usr/bin:/bin" LC_ALL=C TZ=UTC0 \
        "${posix_assignment[@]}" coreutils "$@" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL coreutils case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; printf ' status=%s/%s\n' "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
    fi
}

for posix in 0 1; do
    run_case "$posix"
    run_case "$posix" --help
    run_case "$posix" --version
    run_case "$posix" --h
    run_case "$posix" --v
    run_case "$posix" --help=x
    run_case "$posix" --he=x
    run_case "$posix" --version=x
    run_case "$posix" --unknown
    run_case "$posix" -x
    run_case "$posix" -xy
    run_case "$posix" --
    run_case "$posix" operand --help
    run_case "$posix" operand --version
    run_case "$posix" --coreutils-prog
    run_case "$posix" --coreutils-prog=
    run_case "$posix" --coreutils-prog=missing --help
    run_case "$posix" --coreutils-prog=arch arch
    run_case "$posix" --coreutils-prog=install install --help
    run_case "$posix" --coreutils-prog=true ignored
    run_case "$posix" --coreutils-prog=false ignored
    run_case "$posix" --coreutils-prog=echo
    run_case "$posix" --coreutils-prog=echo echo hello world
    run_case "$posix" --coreutils-prog-shebang=echo /path/to/script hello world
    run_case "$posix" --coreutils-prog-shebang=echo
    run_case "$posix" --coreutils-prog-shebang=missing /path/to/script arg
    run_case "$posix" --coreutils-prog=pwd
    run_case "$posix" --coreutils-prog=basename basename /a/b
    run_case "$posix" --coreutils-prog=dirname dirname /a/b
done

# Direct known, unknown, and *coreutils argv[0] selection paths.
for invocation in echo blah sample-coreutils; do
    cases=$((cases + 1)); set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C \
        LD_LIBRARY_PATH="$gnu_library_path" "$invocation" --version \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    env -i PATH="$root/rbox-bin:/usr/bin:/bin" LC_ALL=C "$invocation" --version \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL coreutils argv0=$invocation status=$gs/$rs"
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# PR_SET_NAME is the observable successful process-name transition; the
# privileged PR_SET_MM_ARG_START attempt is deliberately nonfatal upstream.
for implementation in gnu rbox; do
    if [[ $implementation == gnu ]]; then
        env LD_LIBRARY_PATH="$gnu_library_path" \
            "$gnu" --coreutils-prog=sleep 2 & pid=$!
    else
        "$rbox" coreutils --coreutils-prog=sleep 2 & pid=$!
    fi
    comm=
    for ((waited = 0; waited < 10000; waited++)); do
        IFS= read -r comm </proc/$pid/comm || true
        [[ $comm == sleep ]] && break
    done
    printf '%s' "$comm" >"$root/$implementation.comm"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
done
cases=$((cases + 1))
if cmp -s "$root/gnu.comm" "$root/rbox.comm" && [[ $(<"$root/rbox.comm") == sleep ]]; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL coreutils PR_SET_NAME"
    od -An -tx1 "$root/gnu.comm" "$root/rbox.comm"
fi

for argument in --help --version; do
    cases=$((cases + 1)); set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C \
        LD_LIBRARY_PATH="$gnu_library_path" coreutils "$argument" \
        >/dev/full 2>"$root/g.err"; gs=$?
    env -i PATH="$root/rbox-bin:/usr/bin:/bin" LC_ALL=C coreutils "$argument" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "FAIL coreutils /dev/full=$argument status=$gs/$rs"; fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --version --hel --vers --he --ver --help=x --version=x --unknown
    -x -xy -- --coreutils-prog --coreutils-prog= --coreutils-prog=echo
    --coreutils-prog=true --coreutils-prog=false --coreutils-prog=pwd
    --coreutils-prog=missing --coreutils-prog=arch
    --coreutils-prog-shebang=echo --coreutils-prog-shebang=missing
    operand second echo missing '' - '--help' '--version' 'a b' $'a\nb')
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 9; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'coreutils complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
