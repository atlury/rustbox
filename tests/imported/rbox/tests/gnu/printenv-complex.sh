#!/usr/bin/env bash
# GNU Coreutils 9.11 printenv parser, environ, and seeded argv differentials.
# Copyright (C) 1989-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "printenv-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
manifest=${RBOX_GNU_MANIFEST:-/root/rbox/tests/gnu/coreutils-9.11.tsv}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_PRINTENV:-$gnu_prefix/bin/printenv}
gnu_build=${RBOX_GNU_BUILD:-/opt/src/coreutils-9.11/src}
iterations=${RBOX_GNU_PRINTENV_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
root=$(mktemp -d /tmp/rbox-gnu-printenv.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0
run_case() {
    cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} \
        RBOX_GNU_MANIFEST="$manifest" RBOX_GNU_PREFIX="$gnu_prefix" \
        RBOX_GNU_BUILD="$gnu_build" RBOX_GNU_RBOX="$rbox" \
        "$runner" printenv "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL printenv case=%d argv=' "$cases"; printf ' %q' "$@"; echo
        sed -n '1,120p' "$root/result"
    fi
}

run_case; run_case HOME PATH; run_case HOME RBOX_GNU_MISSING PATH
run_case -0 HOME PATH; run_case -00 HOME; run_case -000 HOME; run_case --null HOME
run_case --nul HOME; run_case --n HOME; run_case --help; run_case --h; run_case --version
run_case --v; run_case --help=x; run_case --h=x; run_case --version=x; run_case --v=x
run_case --null=x; run_case --n=x; run_case --unknown; run_case -x; run_case -0x
run_case -x0; run_case -i; run_case -u; run_case -u X; run_case -uX; run_case -iuX
run_case HOME -0; run_case HOME --help; run_case A=B; run_case -- -x; run_case -- -a
run_case ''; run_case -

mkdir "$root/gnu-bin"; ln -s "$gnu" "$root/gnu-bin/printenv"
direct_case() {
    cases=$((cases + 1)); local envspec=$1; shift
    set +e
    eval "env -i PATH='$root/gnu-bin:/usr/bin:/bin' LC_ALL=C $envspec printenv \"\$@\"" >"$root/g.out" 2>"$root/g.err"; gs=$?
    eval "env -i LC_ALL=C $envspec '$rbox' printenv \"\$@\"" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL printenv direct status=$gs/$rs env=$envspec"
        diff -u "$root/g.out" "$root/r.out" || true; diff -u "$root/g.err" "$root/r.err" || true
    fi
}
direct_case "A=one B=two C='three four'" A B A C
direct_case "A=a B=b" B MISSING A MISSING
direct_case "A=a=b" A A=a
direct_case "-a=b" -- -a

for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] || argv+=("$argument")
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C HOME=/tmp printenv "${argv[@]}" >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C HOME=/tmp "$rbox" printenv "${argv[@]}" >/dev/full 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then pass=$((pass + 1)); else
        fail=$((fail + 1)); echo "FAIL printenv /dev/full=$argument status=$gs/$rs"; diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(-0 -00 -000 -0x -x0 -i -u -uNAME --null --nul --n --null=x --help
    --version --help=x --version=x --unknown -x -xy -- HOME PATH USER LOGNAME
    RBOX_GNU_MISSING '' A=B - -0 --null)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 8; count=$REPLY
    for ((index=0; index<count; index++)); do rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}"); done
    run_case "${argv[@]}"
done
printf 'printenv complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
