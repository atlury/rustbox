#!/usr/bin/env bash
# Boundary and streaming comparisons for GNU Coreutils 9.11 tr.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_TR:-/opt/gnu/coreutils-9.11/bin/tr}
[[ -x $rbox && -x $gnu ]] || exit 2

root=$(mktemp -d /tmp/rbox-tr-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
: >"$root/empty"
printf 'aaabbbcccddd\n' >"$root/text"
for ((byte=0; byte<256; byte++)); do
    printf -v octal '%03o' "$byte"
    printf '%b' "\\$octal" >>"$root/allbytes"
done
/usr/bin/head -c 1048577 /dev/zero | /usr/bin/sed 's/\x0/a/g' >"$root/large"
{
    /usr/bin/head -c 8191 /dev/zero | /usr/bin/sed 's/\x0/a/g'
    printf b
    /usr/bin/head -c 8193 /dev/zero | /usr/bin/sed 's/\x0/a/g'
} >"$root/boundary"

pass=0 fail=0 case_number=0
run_case()
{
    local input=$1; shift
    case_number=$((case_number + 1))
    set +e
    "$gnu" "$@" <"$input" >"$root/gnu.out" 2>"$root/gnu.err"
    local gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=tr "$rbox" tr "$@" \
        <"$input" >"$root/rbox.out" 2>"$root/rbox.err"
    local rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tr boundary=%d GNU=%d Rbox=%d argv=' \
            "$case_number" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/gnu.err" "$root/rbox.err" | sed -n '1,160p' || true
        cmp -l "$root/gnu.out" "$root/rbox.out" | sed -n '1,40p' || true
    fi
}

run_case "$root/empty" a b
run_case "$root/text" a-z A-Z
run_case "$root/allbytes" '\0-\377' '\377-\0'
run_case "$root/allbytes" -cd '\0-\177'
run_case "$root/allbytes" -cs '[:print:]' x
run_case "$root/boundary" -s a
run_case "$root/boundary" -ds b a
run_case "$root/large" a b
run_case "$root/large" -s a
run_case "$root/large" -d a
run_case "$root/empty" '[x*18446744073709551614]' ''
run_case "$root/empty" '[x*18446744073709551615]' y
run_case "$root/empty" '[x*999999999999999999999999999999]' y
run_case "$root/text" -c '[:lower:]' '[X*]'
run_case "$root/text" '[:lower:]' '[:upper:]'
run_case "$root/text" -A '[:lower:]' '[:upper:]'
run_case "$root/text" 'a[b*513]c' '1[x*]2'
run_case "$root/text" '\400-\1' x
run_case "$root/text" -- a-z A-Z

cluster=-
for ((index=0; index<4096; index++)); do cluster+=c; done
run_case "$root/allbytes" "$cluster" '\0-\177' x

large_set=
for ((index=0; index<4096; index++)); do large_set+=a; done
run_case "$root/large" "$large_set" x

printf 'tr adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
