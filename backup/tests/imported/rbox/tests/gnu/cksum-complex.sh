#!/usr/bin/env bash
# GNU Coreutils 9.11 cksum option grammar, interactions, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
gnu=/opt/gnu/coreutils-9.11/bin/cksum
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
iterations=${RBOX_GNU_CKSUM_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
fixture=$(mktemp -d /tmp/rbox-gnu-cksum-complex.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
printf 'alpha\nbeta\n' >"$fixture/a"; : >"$fixture/empty"; printf xyz >"$fixture/b"; mkdir "$fixture/dir"
printf slash >"$fixture/back\\slash"; newline=$'line\nname'; printf newline >"$fixture/$newline"
(cd "$fixture" && "$gnu" -a md5 a >md5-list && "$gnu" -a sha1 --base64 a >base64-list)
cp "$fixture/md5-list" "$fixture/mixed"; printf 'junk\n' >>"$fixture/mixed"; printf 'junk\n' >"$fixture/bad-list"
pass=0 fail=0 case_number=0
run_case() {
    case_number=$((case_number + 1)); local -a environment=(RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=cksum RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" cksum "$@" >"$fixture/log" 2>&1; then pass=$((pass + 1)); else
        local status=$?; fail=$((fail + 1)); printf 'FAIL cksum case=%d status=%d seed=%s argv=' "$case_number" "$status" "$seed"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
    unset case_posix
}

# All short options, clusters, repetitions, required arguments, permutation,
# and POSIXLY_CORRECT stopping behavior.
for args in '' '-b' '-c' '-t' '-w' '-z' '-bc' '-bt' '-cw' '-cz' '-ww' '-zz' \
    '-a md5 a' '-amd5 a' '-l 8 -a blake2b a' '-l8 -ablake2b a' '-a' '-l' \
    '-x' '-bx' '-xb' '-- a' 'a -a md5' 'a --untagged -a sha1' 'a b' '--raw a b'; do
    read -r -a words <<<"$args"; run_case "${words[@]}"
done
case_posix=1; run_case a -a md5
case_posix=1; run_case -a md5 a --untagged

# Every long name, every prefix (including ambiguous prefixes), attached-value
# errors, and the complete semantic-conflict surface.
longs=(algorithm base64 check length raw tag untagged zero ignore-missing quiet status strict warn debug binary text help version)
for name in "${longs[@]}"; do
    for ((n=1; n<=${#name}; n++)); do run_case "--${name:0:n}"; done
    run_case "--$name=x"
done
for args in '--algorithm=bad a' '--algorithm=sha2 a' '--algorithm=sha3 a' \
    '--algorithm=sha2 --length=0 a' '--algorithm=sha3 --length=8 a' \
    '--algorithm=blake2b --length=7 a' '--algorithm=blake2b --length=513 a' \
    '--algorithm=blake2b --length=18446744073709551616 a' \
    '--algorithm=sha2 --length=18446744073709551616 a' \
    '--algorithm=sha3 --length=18446744073709551616 a' \
    '--length=x a' '--length=8 a' '--base64 --raw a' '--tag --text -a md5 a' \
    '--check --tag md5-list' '--check --zero md5-list' '--check --binary md5-list' \
    '--check -a crc md5-list' '--quiet a' '--status a' '--strict a' '--warn a' \
    '--ignore-missing a' '--unknown' '---help'; do
    read -r -a words <<<"$args"; run_case "${words[@]}"
done

# Formatting and file-name corner cases.
for algorithm in bsd sysv crc crc32b md5 sha1 sha224 sha256 sha384 sha512 sm3; do
    run_case -a "$algorithm" a empty
    run_case -a "$algorithm" --base64 --untagged a
    run_case -a "$algorithm" --raw a
done
for bits in 8 16 24 64 128 224 256 384 504 512; do
    run_case -a blake2b -l "$bits" a
done
for bits in 224 256 384 512; do run_case -a sha2 -l "$bits" a; run_case -a sha3 -l "$bits" a; done
run_case 'back\slash'; run_case "$newline"; run_case -z "$newline"; run_case --tag "$newline"
run_case -c md5-list; run_case -c base64-list; run_case -cw mixed; run_case -c --strict mixed
run_case -c bad-list; run_case -c --status bad-list; run_case -c --ignore-missing md5-list
run_case dir; run_case -c dir

# cksum.c line-buffers stdout and registers close_stdout before parsing.
# Cover ordinary/tagged/raw/base64 generation, verification, help, and version.
output_case()
{
    case_number=$((case_number + 1)); local gs=0 rs=0
    (cd "$fixture" && "$gnu" "$@" >/dev/full) 2>"$fixture/ge" || gs=$?
    (cd "$fixture" && _RBOX_TEST_NATIVE_COREUTILS=cksum "$rbox" cksum "$@" >/dev/full) \
        2>"$fixture/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$fixture/ge" "$fixture/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL cksum output=/dev/full GNU=%d Rbox=%d argv=' "$gs" "$rs"; printf ' %q' "$@"; printf '\n'
        diff -u "$fixture/ge" "$fixture/re" || true
    fi
}
output_case a
output_case -a md5 a
output_case -a sha1 --base64 --untagged a
output_case -a blake2b -l24 --raw a
output_case -c md5-list
output_case --help
output_case --version

# Stable randomized combinations of every flag family. Required arguments are
# kept atomic; invalid and contradictory combinations are deliberately common.
state=$((seed & 2147483647))
rand() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$state; }
options=(-b -c -t -w -z --base64 --raw --tag --untagged --debug --ignore-missing --quiet --status --strict
    --algorithm=bsd --algorithm=sysv --algorithm=crc --algorithm=crc32b --algorithm=md5 --algorithm=sha1
    --algorithm=sha224 --algorithm=sha256 --algorithm=sha384 --algorithm=sha512 --algorithm=sha2 --algorithm=sha3
    --algorithm=blake2b --algorithm=sm3 --algorithm=bad --length=0 --length=7 --length=8 --length=224
    --length=256 --length=384 --length=512 --length=513 --length=x --help --version --unknown --)
operands=(a b empty missing dir md5-list base64-list mixed bad-list - '' '-b' '--check')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand; count=$((REPLY % 9)); for ((j=0;j<count;j++)); do rand; argv+=("${options[REPLY % ${#options[@]}]}"); done
    rand; count=$((REPLY % 4)); for ((j=0;j<count;j++)); do rand; argv+=("${operands[REPLY % ${#operands[@]}]}"); done
    rand; if ((REPLY % 2)); then for ((j=${#argv[@]}-1;j>0;j--)); do rand; k=$((REPLY%(j+1))); tmp=${argv[j]}; argv[j]=${argv[k]}; argv[k]=$tmp; done; fi
    ((iteration % 2 == 0)) && case_posix=1
    run_case "${argv[@]}"
done

echo "GNU cksum complex: $pass pass, $fail fail (seed=$seed)"
((fail == 0))
