#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 comm streaming, collation, and output tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/comm
root=$(mktemp -d /tmp/rbox-gnu-comm-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$root/bin"
ln -s "$gnu" "$root/bin/comm"

awk 'BEGIN { for (i=0; i<70000; i++) printf "a"; print "1"; for (i=0; i<90000; i++) printf "b"; print "2" }' >"$fixture/long-a"
awk 'BEGIN { for (i=0; i<70000; i++) printf "a"; print "1"; for (i=0; i<90000; i++) printf "c"; print "2" }' >"$fixture/long-b"
awk 'BEGIN { for (i=0; i<20000; i++) printf "%08d\n", i * 2 }' >"$fixture/many-a"
awk 'BEGIN { for (i=0; i<20000; i++) printf "%08d\n", i * 2 + 1 }' >"$fixture/many-b"
printf 'a\000x\na\000z\nb\n' >"$fixture/nul-a"
printf 'a\000x\na\000y\nc\n' >"$fixture/nul-b"
printf 'd\nc\nb\na\n' >"$fixture/reverse-a"
printf 'd\nc\nb\na\n' >"$fixture/reverse-b"
printf '0\0002\0004' >"$fixture/zero-a"
printf '1\0002\0003\000' >"$fixture/zero-b"
printf '0\n1\n2\n3\n' >"$fixture/stdin"
: >"$fixture/empty"

pass=0
fail=0
run_case()
{
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=comm RBOX_GNU_FIXTURE="$fixture" \
        "$runner" comm "$@" >"$root/log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL comm adversarial argv='
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,160p' "$root/log"
    fi
}
run_stdin()
{
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=comm RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/stdin" "$runner" comm "$@" >"$root/log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL comm adversarial stdin argv='
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,160p' "$root/log"
    fi
}

run_case long-a long-b
run_case -123 --total long-a long-b
run_case --check-order long-a long-b
run_case many-a many-b
run_case -123 --total many-a many-b
run_case nul-a nul-b
run_case --check-order nul-a nul-b
run_case --nocheck-order reverse-a reverse-b
run_case --check-order reverse-a reverse-b
run_case -z zero-a zero-b
run_case -z -123 --total --output-delimiter= zero-a zero-b
run_case --output-delimiter=$'\n<>\n' nul-a nul-b
run_case --output-delimiter=$'\t\t' --total long-a long-b
run_case --output-delimiter=, --output-delimiter=, long-a long-b
run_case --output-delimiter=, --output-delimiter= long-a long-b
run_stdin - empty
run_stdin empty -
run_stdin - -

output_case()
{
    local gs=0 rs=0
    "$root/bin/comm" "$@" >/dev/full 2>"$root/ge" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=comm "$rbox" comm "$@" >/dev/full 2>"$root/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL comm /dev/full GNU=%d Rbox=%d argv=' "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/ge" "$root/re" || true
    fi
}
output_case "$fixture/long-a" "$fixture/long-b"
output_case --total "$fixture/empty" "$fixture/empty"
output_case --help
output_case --version

echo "GNU comm adversarial: $pass pass, $fail fail"
((fail == 0))
