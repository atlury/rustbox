#!/usr/bin/env bash
# Differential transcription of Coreutils 9.11 tests/cksum/b2sum.sh.
# Copyright (C) 2016-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/b2sum
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
fixture=$(mktemp -d /tmp/rbox-b2sum-original.XXXXXX) || exit 2
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
pass=0 fail=0
check()
{
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=b2sum RBOX_GNU_RBOX="$rbox" RBOX_GNU_FIXTURE="$fixture" \
        "$runner" b2sum "$@" >"$fixture/log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL original b2sum argv='; printf ' %q' "$@"; printf '\n'
        sed -n '1,240p' "$fixture/log"
    fi
}

# Tagged, OpenSSL-tagged, mixed inferred-length, and awkward-name records.
for name in a ' b' '*c' 44 ' '; do printf '%s\n' "$name" >"$fixture/$name"; done
(cd "$fixture"
 : >check.b2sum
 for name in a ' b' '*c' 44 ' '; do
     "$gnu" -l0 --tag "$name" >>check.b2sum
     "$gnu" -l128 --tag "$name" >>check.b2sum
 done
 sed 's/ //; s/ =/=/' check.b2sum >openssl.b2sum
 "$gnu" --text -l0 /dev/null >plain-512
 "$gnu" --text -l128 /dev/null >plain-128
 printf '%s\n' BLAKE2 BLAKE2b BLAKE2- 'BLAKE2(' 'BLAKE2 (' >crash.check
 printf '0A0BA0' >overflow.check)
check --strict -c check.b2sum
check --strict -c openssl.b2sum
check -l0 --strict -c plain-512
check --strict -c plain-512
check -l128 --strict -c plain-128
check --strict -c plain-128
check -c crash.check
check -c overflow.check
check -l123 -l128 /dev/null
for length in 513 1024 18446744073709551616; do check -l "$length" /dev/null; done

# The reference checksum from the unchanged upstream program.
printf '%s\n' \
  '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce  /dev/null' \
  'cae66941d9efbd404e4d88758ea67670  /dev/null' >"$fixture/check.vals"
check --length=128 check.vals

echo "GNU b2sum original: $pass pass, $fail fail"
((fail == 0))
