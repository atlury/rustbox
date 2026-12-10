#!/usr/bin/env bash
# GNU Coreutils 9.11 echo parser, V9 escapes, output, and argv suite.
# Copyright (C) 1987-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin
in_chroot=0
[[ -f /etc/apk/repositories ]] && in_chroot=1
if (( ! in_chroot )) && [[ ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "echo-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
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
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/echo
iterations=${RBOX_GNU_ECHO_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-echo.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0
run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} RBOX_GNU_RBOX=$rbox \
        RBOX_GNU_MANIFEST=$repo_root/tests/gnu/coreutils-9.11.tsv \
        RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" echo "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL echo case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; echo; sed -n '1,120p' "$root/result"
    fi
}

run_case 0
run_case 0 hello world
run_case 0 '' ''
run_case 0 -n hello
run_case 0 -nnn hello world
run_case 0 -e 'a\nb' 'c\td'
run_case 0 -e '\a\b\e\f\n\r\t\v\\'
run_case 0 -e '\c' ignored
run_case 0 -e 'before\cafter' ignored
run_case 0 -e '\x\x0\x00\x4a\xFF\xz'
run_case 0 -e '\0\00\000\0000\0123\0777'
run_case 0 -e '\1\12\123\1234\400\777\8\E'
run_case 0 -e $'raw-\xff-\\x80-\\c-tail' ignored
run_case 0 $'plain-\xff' $'-\x80'
run_case 0 -e -E 'a\nb'
run_case 0 -E -e 'a\nb'
run_case 0 -neE 'a\nb'
run_case 0 -Een 'a\nb'
run_case 0 -nex value
run_case 0 - value
run_case 0 -- value
run_case 0 --help
run_case 0 --version
run_case 0 --hel
run_case 0 --vers
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --help extra
run_case 0 extra --help
run_case 0 --version extra
run_case 1
run_case 1 --help
run_case 1 --version
run_case 1 -e 'a\nb'
run_case 1 -E 'a\nb'
run_case 1 -n -e 'a\nb'
run_case 1 -n -E 'a\nb'
run_case 1 -nE foo
run_case 1 -n -Ee 'a\tb'
run_case 1 -nfoo 'a\tb'
run_case 1 -- 'a\tb'

printf -v large '%65536s' ''
large=${large// /x}
run_case 0 "$large"

mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/echo"
for argument in normal stop --help --version; do
    case $argument in
        normal) argv=(hello) ;;
        stop) argv=(-e 'before\cafter') ;;
        *) argv=("$argument") ;;
    esac
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C echo "${argv[@]}" \
        >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" echo "${argv[@]}" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL echo /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

for argument in normal stop --help --version; do
    case $argument in
        normal) argv=(hello) ;;
        stop) argv=(-e 'before\cafter') ;;
        *) argv=("$argument") ;;
    esac
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C echo "${argv[@]}" \
        1>&- 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" echo "${argv[@]}" \
        1>&- 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL echo closed-stdout=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(-n -e -E -ne -en -nE -Ee -nnn -eEn -nex -x - -- --help --version
    --hel --vers --help=x --version=x '' plain 'a b' 'a\nb' 'a\tb'
    'x\cy' '\a\b\e\f\n\r\t\v\\' '\x\x0\x41\x4a\xz'
    '\0\00\000\0000\0123\0777' '\1\12\123\1234\400\777\8\E'
    $'a\nb' $'a\tb' $'raw-\xff' $'-\x80')
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 9; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'echo complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
