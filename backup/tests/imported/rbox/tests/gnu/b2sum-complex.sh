#!/bin/sh
# BLAKE2b block/payload and checksum-list differential coverage.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/b2sum
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
[ -x "$runner" ] && [ -x "$gnu" ] || exit 2

fixture=$(mktemp -d /tmp/rbox-b2sum-complex.XXXXXX) || exit 2
log=$(mktemp /tmp/rbox-b2sum-complex-log.XXXXXX) || exit 2
trap 'rm -rf "$fixture"; rm -f "$log"' EXIT HUP INT TERM

pass=0 fail=0
mkdir "$fixture/dir"
check()
{
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=b2sum RBOX_GNU_FIXTURE="$fixture" \
        "$runner" b2sum "$@" >"$log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        cat "$log"
    fi
}

# Exercise both sides of every BLAKE2b block and I/O-buffer boundary.
for size in 0 1 2 3 7 8 15 16 31 63 64 65 127 128 129 255 256 257 \
    4095 4096 4097 32767 32768 32769; do
    dd if=/dev/zero of="$fixture/bytes-$size" bs=1 count="$size" 2>/dev/null
done
for bits in 8 16 24 32 64 128 160 224 256 384 504 512; do
    for size in 0 1 2 3 7 8 15 16 31 63 64 65 127 128 129 255 256 257 \
        4095 4096 4097 32767 32768 32769; do
        check -l "$bits" "bytes-$size"
    done
done

printf payload >"$fixture/a"
printf other >"$fixture/b"
printf slash >"$fixture/back\\slash"
newline_name=$(printf 'line\nname')
printf newline >"$fixture/$newline_name"
(cd "$fixture" && "$gnu" a >list && "$gnu" --tag a >tag \
    && "$gnu" -l8 a >short && "$gnu" 'back\slash' >escaped \
    && "$gnu" "$newline_name" >newline-list)

digest=$(cut -d' ' -f1 "$fixture/list")
printf '# comment\r\n\r\n' >"$fixture/mixed"
cat "$fixture/list" >>"$fixture/mixed"
printf 'junk\r\n' >>"$fixture/mixed"
printf '%s a\n' "$digest" >"$fixture/reversed"
printf '%s *a\r\n' "$digest" >"$fixture/crlf"
printf '%s  missing\n' "$digest" >"$fixture/missing"
printf 'junk\n' >"$fixture/bad"
for size in 32767 32768 32769; do
    head -c "$size" /dev/zero | tr '\0' ' ' >"$fixture/check-boundary-$size"
    cat "$fixture/list" >>"$fixture/check-boundary-$size"
done
tr -d '\n' <"$fixture/list" >"$fixture/unterminated"

check 'back\slash'
check "$newline_name"
check -z 'back\slash'
check --tag 'back\slash'
check -c list
check -c tag
check -c short
check -c escaped
check -c newline-list
check -cw mixed
check -c --strict mixed
check -c reversed
check -c crlf
check -c bad
check -c missing
check -c --status missing
check -c --ignore-missing missing
check -c list tag
check -c --length=8 list
check -c check-boundary-32767
check -c check-boundary-32768
check -c check-boundary-32769
check -c unterminated
check dir
check -c dir

# Parser ordering, optional-state precedence, and every public flag.
check --help
check --hel
check --version
check --vers
check --unknown
check -x
check -l
check --length
check --length=
check -l+8 a
check -l-1 a
check -l9 a
check -l513 a
check -l8 -l128 a
check --binary a
check --text a
check --binary --text a
check --text --binary a
check --tag a
check --tag --binary a
check --tag --text a
check --zero a
check --check --zero list
check --check --tag list
check --check --binary list
check --ignore-missing
check --quiet
check --status
check --strict
check --warn
check --quiet --warn -c mixed
check --warn --status -c mixed
check --status --quiet -c list
check -- --help
check a b

posix_check()
{
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=b2sum RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" "$runner" b2sum "$@" >"$log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL b2sum POSIX argv=$*"; cat "$log"
    fi
}
posix_check a -b
posix_check a -l8
posix_check a --help

# The pinned main line-buffers stdout and registers close_stdout before option
# parsing, so generation, verification, help, and version must all report the
# real ENOSPC device identically.
output_check()
{
    gs=0; rs=0
    (cd "$fixture" && "$gnu" "$@" >/dev/full) 2>"$fixture/ge" || gs=$?
    (cd "$fixture" && _RBOX_TEST_NATIVE_COREUTILS=b2sum "$rbox" b2sum "$@" >/dev/full) \
        2>"$fixture/re" || rs=$?
    if [ "$gs" -eq "$rs" ] && cmp -s "$fixture/ge" "$fixture/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL b2sum /dev/full GNU=$gs Rbox=$rs argv=$*"
        diff -u "$fixture/ge" "$fixture/re" || true
    fi
}
output_check a
output_check -c list
output_check --help
output_check --version

echo "GNU b2sum complex: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
