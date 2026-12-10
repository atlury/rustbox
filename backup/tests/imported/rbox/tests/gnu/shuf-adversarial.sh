#!/usr/bin/env bash
# Adversarial allocation, sparse-range, descriptor, and output tests for shuf.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/shuf
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-shuf-adversarial.XXXXXX)
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
pass=0 fail=0

record()
{
    local name=$1
    shift
    if "$@"; then
        pass=$((pass + 1))
    else
        printf 'FAIL shuf adversarial: %s\n' "$name"
        fail=$((fail + 1))
    fi
}

dd if=/dev/zero bs=1M count=4 status=none >"$root/random"

# A huge but valid head count must not be reserved before the first record.
# The 9 MiB one-record file selects reservoir mode while keeping live data
# below the 32 MiB process ceiling.
dd if=/dev/zero bs=1M count=9 status=none | tr '\0' X >"$root/one-line"
huge_head_case()
{
    local gs=0 rs=0
    (ulimit -v 32768; "$gnu" -n18446744073709551614 --random-source="$root/random" \
        "$root/one-line" >"$root/huge.gnu") 2>"$root/huge.gnu.err" || gs=$?
    (ulimit -v 32768; "$rbox" shuf -n18446744073709551614 \
        --random-source="$root/random" "$root/one-line" >"$root/huge.rbox") \
        2>"$root/huge.rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/huge.gnu" "$root/huge.rbox" \
        && cmp -s "$root/huge.gnu.err" "$root/huge.rbox.err"
}
record incremental-reservoir-allocation huge_head_case

# Many short records exercise GNU's streaming reservoir algorithm rather than
# retaining the full input or one allocation per rejected line.
awk 'BEGIN { for (i=0; i<700000; i++) printf "%011d\n", i }' >"$root/many-lines"
reservoir_case()
{
    local gs=0 rs=0
    (ulimit -v 24576; "$gnu" -n7 --random-source="$root/random" \
        "$root/many-lines" >"$root/reservoir.gnu") 2>"$root/reservoir.gnu.err" || gs=$?
    (ulimit -v 24576; "$rbox" shuf -n7 --random-source="$root/random" \
        "$root/many-lines" >"$root/reservoir.rbox") 2>"$root/reservoir.rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/reservoir.gnu" "$root/reservoir.rbox" \
        && cmp -s "$root/reservoir.gnu.err" "$root/reservoir.rbox.err"
}
record bounded-streaming-reservoir reservoir_case

# The sparse randperm path must remain sublinear in a billion-element range
# and must not regress to the former quadratic vector scan.
sparse_case()
{
    local gs=0 rs=0
    (ulimit -v 24576; "$gnu" -n10000 -i0-999999999 --random-source="$root/random" \
        >"$root/sparse.gnu") 2>"$root/sparse.gnu.err" || gs=$?
    (ulimit -v 24576; "$rbox" shuf -n10000 -i0-999999999 \
        --random-source="$root/random" >"$root/sparse.rbox") 2>"$root/sparse.rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/sparse.gnu" "$root/sparse.rbox" \
        && cmp -s "$root/sparse.gnu.err" "$root/sparse.rbox.err"
}
record sparse-billion-range sparse_case

# Output errors must terminate with GNU's exact status and diagnostic bytes.
full_case()
{
    local gs=0 rs=0
    "$gnu" -e --random-source="$root/random" alpha >/dev/full \
        2>"$root/full.gnu.err" || gs=$?
    "$rbox" shuf -e --random-source="$root/random" alpha >/dev/full \
        2>"$root/full.rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/full.gnu.err" "$root/full.rbox.err"
}
record output-failure full_case

echo "GNU shuf adversarial: $pass pass, $fail fail"
((fail == 0))
