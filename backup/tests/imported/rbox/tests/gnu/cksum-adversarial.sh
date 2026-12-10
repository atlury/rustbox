#!/usr/bin/env bash
# GNU Coreutils 9.11 cksum adversarial state/resource regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/cksum
[[ -x $rbox && -x $gnu ]] || exit 2

work=$(mktemp -d /tmp/rbox-cksum-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
for size in 0 1 31 32 33 63 64 65 127 128 129 65535 65536 65537; do
    dd if=/dev/zero of="$work/n$size" bs=1 count="$size" status=none
done
truncate -s 64M "$work/large"
printf 'alpha\nbeta\n' >"$work/a"
(cd "$work" && "$gnu" -a md5 a >valid)
{
    printf '# comment\ninvalid line\n'
    printf 'BLAKE2b (a) = invalid\n'
    printf 'SM3 (missing) = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
} >"$work/malformed"
printf 'TUdJ=  a\n' >"$work/bad-base64"
printf 'MD5 (a) = d41d8cd98f00b204e9800998ecf8427e\0trailer\n' >"$work/nul-list"

pass=0 fail=0 case_number=0
compare()
{
    local tunables=$1 fd_limit=$2
    shift 2
    case_number=$((case_number + 1))
    set +e
    (ulimit -n "$fd_limit"; cd "$work" && GLIBC_TUNABLES="$tunables" \
        exec -a cksum "$gnu" "$@") >"$work/gnu.stdout" 2>"$work/gnu.stderr"
    local gnu_status=$?
    (ulimit -n "$fd_limit"; cd "$work" && GLIBC_TUNABLES="$tunables" \
        _RBOX_TEST_NATIVE_COREUTILS=cksum "$rbox" cksum "$@") \
        >"$work/rbox.stdout" 2>"$work/rbox.stderr"
    local rbox_status=$?
    set -e
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$work/gnu.stdout" "$work/rbox.stdout" \
        && cmp -s "$work/gnu.stderr" "$work/rbox.stderr"; then
        pass=$((pass + 1))
    else
        printf 'FAIL cksum adversarial case=%d GNU=%d Rbox=%d argv=' \
            "$case_number" "$gnu_status" "$rbox_status"
        printf ' %q' "$@"
        printf '\nGNU stdout:\n'; od -An -tx1c "$work/gnu.stdout" | head -30
        printf 'GNU stderr:\n'; od -An -tx1c "$work/gnu.stderr" | head -30
        printf 'Rbox stdout:\n'; od -An -tx1c "$work/rbox.stdout" | head -30
        printf 'Rbox stderr:\n'; od -An -tx1c "$work/rbox.stderr" | head -30
        fail=$((fail + 1))
    fi
}

boundaries=()
for size in 0 1 31 32 33 63 64 65 127 128 129 65535 65536 65537; do
    boundaries+=("n$size")
done
compare '' 32 "${boundaries[@]}"
compare '' 32 -a crc32b "${boundaries[@]}"
compare '' 32 -a md5 "${boundaries[@]}"
compare '' 32 -a sha3 -l512 "${boundaries[@]}"
compare '' 32 -a blake2b -l8 "${boundaries[@]}"
compare '' 32 -a crc large
compare '' 32 -a crc32b large
compare '' 32 -a sha256 large

# Parser state after rejected tagged records, embedded NULs, bad padding,
# missing files, and constrained descriptor availability.
compare '' 8 --warn --strict -c malformed
compare '' 8 --status --warn --ignore-missing -c malformed
compare '' 8 -a sha1 -c bad-base64
compare '' 8 --warn -c nul-list
compare '' 8 -c valid valid valid valid
compare '' 8 dir missing a

# GNU reads only the final glibc.cpu.hwcaps assignment, and CRC32B performs
# its backend diagnostic for each file while POSIX CRC caches it once.
compare 'glibc.cpu.hwcaps=-PCLMULQDQ:glibc.cpu.hwcaps=-AVX2' 32 --debug a a
compare 'glibc.cpu.hwcaps=-PCLMULQDQ:glibc.cpu.hwcaps=-AVX2' 32 --debug -a crc32b a a
compare 'glibc.cpu.hwcaps=-AVX512F,-AVX512BW,-VPCLMULQDQ,-AVX2,-PCLMULQDQ' 32 --debug a

# Exercise a large getopt state vector without approaching ARG_MAX.
many_options=()
for ((i=0; i<4096; i++)); do many_options+=(--untagged); done
compare '' 32 "${many_options[@]}" -a md5 a

echo "GNU cksum adversarial: $pass pass, $fail fail"
((fail == 0))
