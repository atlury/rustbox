#!/usr/bin/env bash
# GNU Coreutils 9.11 basename option/state and seeded argv differentials.
# Copyright (C) 1990-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
if [[ ! -f /etc/apk/repositories && ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "basename-complex: chroot required (or explicitly set RBOX_GNU_ALLOW_HOST=1 for this stateless test)" >&2
    exit 2
fi

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_BASENAME_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
root=$(mktemp -d /tmp/rbox-gnu-basename.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case()
{
    cases=$((cases + 1))
    if "$runner" basename "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL basename case=%d argv=' "$cases"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,120p' "$root/result"
    fi
}

run_case
run_case /usr/bin/sort
run_case include/stdio.h .h
run_case -s .h include/stdio.h
run_case -a any/str1 any/str2
run_case -z /usr/bin/sort
run_case -azs.h one.h two.h
run_case --multiple one two
run_case --suffix=.h one.h two.h
run_case --suffix .h one.h two.h
run_case operand --help
run_case -- operand --help
run_case ''
run_case / /
run_case // /
run_case /// /
run_case fs fs
run_case fs/ s/
run_case one two three
for option in --help --version -s --suffix --s --zero=x -ax; do run_case "$option"; done

mkdir "$root/gnu-bin"
ln -s "$gnu_prefix/bin/basename" "$root/gnu-bin/basename"
for argument in --help --version /usr/bin/sort; do
    set +e
    env -i PATH="$root/gnu-bin" LC_ALL=C basename "$argument" > /dev/full 2>"$root/gnu.err"
    gnu_status=$?
    env -i LC_ALL=C "$rbox" basename "$argument" > /dev/full 2>"$root/rbox.err"
    rbox_status=$?
    set -e
    cases=$((cases + 1))
    if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL basename %q /dev/full status GNU=%s Rbox=%s\n' \
            "$argument" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-a -z -aa -zz -az -za -s -s.h -as.h -azs.h -sx -ax --multiple --m --mul
    --zero --z --suffix --s --suf --suffix=.h --suffix= --multiple=x --zero=x
    --help --version --help=x --version=x --unknown -x -xy --)
operands=('/usr/bin/sort' 'include/stdio.h' '.h' 'one.h' 'two.h' '/' '//' '///'
    '' - '-a' '--help' 'a b' $'a\nb')
for ((round = 0; round < iterations; round++)); do
    argv=()
    rand_below 6
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    rand_below 7
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    done
    run_case "${argv[@]}"
done

printf 'basename complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
