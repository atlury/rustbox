#!/usr/bin/env bash
# GNU Coreutils 9.11 dirname parser/path state and seeded argv differentials.
# Copyright (C) 1990-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
in_chroot=0
[[ -f /etc/apk/repositories ]] && in_chroot=1
if (( ! in_chroot )) && [[ ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "dirname-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
fi

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
if (( in_chroot )); then
    default_runner=/src/scripts/test-gnu-coreutils.sh
    default_rbox=/src/target/release/rbox
else
    default_runner=$repo_root/scripts/test-gnu-coreutils.sh
    default_rbox=$repo_root/target/release/rbox
fi
runner=${RBOX_GNU_RUNNER:-$default_runner}
rbox=${RBOX_GNU_RBOX:-$default_rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_DIRNAME_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-dirname.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case()
{
    local posix=${1:-0}
    shift
    cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_RBOX=$rbox \
        RBOX_GNU_MANIFEST=$repo_root/tests/gnu/coreutils-9.11.tsv \
        RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" dirname "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL dirname case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,120p' "$root/result"
    fi
}

run_case 0
run_case 0 d/f
run_case 0 /d/f
run_case 0 d/f/
run_case 0 d/f//
run_case 0 f
run_case 0 /
run_case 0 //
run_case 0 ///
run_case 0 //a//
run_case 0 ///a///
run_case 0 ///a///b
run_case 0 ///a//b/
run_case 0 ''
run_case 0 a/b c/d
run_case 0 -z a/b c/d
run_case 0 a/b -z c/d
run_case 0 --zero a/b
run_case 0 --zer a/b
run_case 0 --z a/b
run_case 0 --help
run_case 0 operand --help
run_case 0 -- operand --help
run_case 0 --version
run_case 0 operand --version
run_case 0 --zero=x a/b
run_case 0 --z=x a/b
run_case 0 --help=x
run_case 0 --h=x
run_case 0 --version=x
run_case 0 --v=x
run_case 0 --unknown
run_case 0 -zx a/b
run_case 0 -xz a/b
run_case 0 - a/b
run_case 0 -- -z --zero --help
run_case 1 a/b -z
run_case 1 a/b --help
run_case 1 a/b --version
run_case 1 a/b -- -z
run_case 1 -z a/b c/d
run_case 1 --zero a/b
run_case 1 -- a/b -z

mkdir "$root/gnu-bin"
ln -s "$gnu_prefix/bin/dirname" "$root/gnu-bin/dirname"
for argument in /usr/bin/sort --help --version; do
    set +e
    env -i PATH="$root/gnu-bin" LC_ALL=C dirname "$argument" > /dev/full 2>"$root/gnu.err"
    gnu_status=$?
    env -i LC_ALL=C "$rbox" dirname "$argument" > /dev/full 2>"$root/rbox.err"
    rbox_status=$?
    set -e
    cases=$((cases + 1))
    if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL dirname %q /dev/full status GNU=%s Rbox=%s\n' \
            "$argument" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-z -zz -zzz -zx -xz --zero --zer --z --zero=x --help --version
    --help=x --version=x --unknown -x -xy --)
operands=('a/b' '/usr/bin/' '/' '//' '///' '.' '..' '' '-' '-z' '--zero'
    'a b/c' $'a\nb/c')
for ((round = 0; round < iterations; round++)); do
    argv=()
    rand_below 5
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    rand_below 6
    count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    done
    rand_below 2
    if ((REPLY)); then
        for ((index = ${#argv[@]} - 1; index > 0; index--)); do
            rand_below $((index + 1))
            swap=$REPLY
            value=${argv[$index]}
            argv[$index]=${argv[$swap]}
            argv[$swap]=$value
        done
    fi
    rand_below 2
    run_case "$REPLY" "${argv[@]}"
done

printf 'dirname complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
