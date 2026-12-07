#!/usr/bin/env bash
# GNU Coreutils 9.11 nproc parser, OpenMP, affinity, quota, and argv suite.
# Copyright (C) 2009-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "nproc-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
manifest=${RBOX_GNU_MANIFEST:-/root/rbox/tests/gnu/coreutils-9.11.tsv}
gnu=${RBOX_GNU_NPROC:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/nproc}
gnu_build=${RBOX_GNU_BUILD:-/opt/src/coreutils-9.11/src}
iterations=${RBOX_GNU_NPROC_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
root=$(mktemp -d /tmp/rbox-gnu-nproc.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0
run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_MANIFEST=$manifest \
       RBOX_GNU_RBOX=$rbox RBOX_GNU_BUILD=$gnu_build RBOX_GNU_POSIXLY_CORRECT=$posix \
       "$runner" nproc "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL nproc case=%d posix=%d argv=' "$cases" "$posix"; printf ' %q' "$@"; echo
        sed -n '1,140p' "$root/result"
    fi
}
run_case 0; run_case 0 --all; run_case 0 --a; run_case 0 --ignore=0; run_case 0 --ignore=1
run_case 0 --ignore 1; run_case 0 --i=999999; run_case 0 --ignore=18446744073709551615
run_case 0 --ignore=18446744073709551616; run_case 0 --ignore=+1; run_case 0 --ignore=' 1'
run_case 0 --ignore='1 '; run_case 0 --ignore=-1; run_case 0 --ignore=x; run_case 0 --ignore=
run_case 0 --ignore; run_case 0 --all=x; run_case 0 --help; run_case 0 --version
run_case 0 --help=x; run_case 0 --version=x; run_case 0 --unknown; run_case 0 -x
run_case 0 extra; run_case 0 extra --help; run_case 0 -- extra --help
run_case 1 extra --help; run_case 1 extra --all; run_case 1 --all extra --ignore=1

mkdir "$root/gnu-bin"; ln -s "$gnu" "$root/gnu-bin/nproc"
env_case() {
    local limit=$1 threads=$2; shift 2; cases=$((cases + 1)); set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C OMP_THREAD_LIMIT="$limit" OMP_NUM_THREADS="$threads" nproc "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C OMP_THREAD_LIMIT="$limit" OMP_NUM_THREADS="$threads" "$rbox" nproc "$@" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1)); else
        fail=$((fail + 1)); echo "FAIL nproc OMP limit=<$limit> threads=<$threads> status=$gs/$rs"
        diff -u "$root/g.out" "$root/r.out" || true; diff -u "$root/g.err" "$root/r.err" || true
    fi
}
env_case '' ''; env_case 1 0; env_case '' '2,2,1'; env_case '' '2,ignored'; env_case '' 2bad
env_case '' -2; env_case 1 '2,2,1'; env_case 0 '2,2,1'; env_case 1bad '2,2,1'
env_case 1 '+2'; env_case ' 3 ' ' 2 ,ignored'; env_case 2 42 --ignore=40; env_case 1 42 --all

for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] || argv+=("$argument"); cases=$((cases + 1)); set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C nproc "${argv[@]}" >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" nproc "${argv[@]}" >/dev/full 2>"$root/r.err"; rs=$?; set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1)); else
        fail=$((fail + 1)); echo "FAIL nproc /dev/full=$argument status=$gs/$rs"; diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--all --a --al --all=x --ignore=0 --ignore=1 --ignore=2 --ignore=999999
    --ignore=18446744073709551615 --ignore=18446744073709551616 --ignore=-1
    --ignore=+1 --ignore=x --ignore '' 0 1 02 999999 -1 +1 x $' 1' $'1 '
    --help --version --help=x --version=x --unknown -x -xy -- - extra)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 8; count=$REPLY
    for ((index=0; index<count; index++)); do rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}"); done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'nproc complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
