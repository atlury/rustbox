#!/usr/bin/env bash
# Adversarial resource, device-error, progress, and descriptor tests for shred.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/shred
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-shred-adversarial.XXXXXX)
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
pass=0 fail=0

record()
{
    local name=$1
    shift
    if "$@"; then
        pass=$((pass + 1))
    else
        printf 'FAIL shred adversarial: %s\n' "$name"
        fail=$((fail + 1))
    fi
}

# A complete 64 MiB pass must fit well below the input size in virtual memory.
dd if=/dev/zero bs=1M count=65 status=none | tr '\0' U >"$root/random"
truncate -s 64M "$root/gnu-large"
truncate -s 64M "$root/rbox-large"
large_case()
{
    local gs=0 rs=0
    (ulimit -v 24576; "$gnu" --random-source="$root/random" -x -n1 -s64M "$root/gnu-large") \
        2>"$root/gnu-large.err" || gs=$?
    (ulimit -v 24576; "$rbox" shred --random-source="$root/random" -x -n1 -s64M \
        "$root/rbox-large") 2>"$root/rbox-large.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu-large.err" "$root/rbox-large.err" \
        && cmp -s "$root/gnu-large" "$root/rbox-large"
}
record bounded-memory large_case

# An unknown-length descriptor that reports ENOSPC must terminate after the
# first failed block instead of looping or retaining an unbounded buffer.
full_case()
{
    local gs=0 rs=0
    timeout 10 "$gnu" --random-source="$root/random" -n1 - >/dev/full \
        2>"$root/gnu-full.err" || gs=$?
    timeout 10 "$rbox" shred --random-source="$root/random" -n1 - >/dev/full \
        2>"$root/rbox-full.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu-full.err" "$root/rbox-full.err"
}
record unknown-length-enospc full_case

# 2,000 sequential operands under a 16-descriptor limit detect leaked input,
# target, random-source, or directory descriptors.
mkdir "$root/gnu-many" "$root/rbox-many"
for ((i=0; i<2000; i++)); do
    : >"$root/gnu-many/f$i"
    : >"$root/rbox-many/f$i"
done
many_case()
{
    local gs=0 rs=0
    (cd "$root/gnu-many"; ulimit -n 16; "$gnu" -n0 f*) 2>"$root/gnu-many.err" || gs=$?
    (cd "$root/rbox-many"; ulimit -n 16; "$rbox" shred -n0 f*) \
        2>"$root/rbox-many.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu-many.err" "$root/rbox-many.err"
}
record descriptor-leak many_case

# Throttle an eight-block random source so both implementations cross GNU's
# five-second progress threshold and emit the exact intermediate/final lines.
slow_case()
{
    local implementation=$1 mode=$2 directory=$3
    mkdir "$directory"
    mkfifo "$directory/random"
    truncate -s 524288 "$directory/target"
    (
        exec 3>"$directory/random"
        for ((i=0; i<8; i++)); do
            dd if=/dev/zero bs=65536 count=1 status=none >&3
            sleep 1
        done
    ) &
    local producer=$!
    if [[ $mode == rbox ]]; then
        (cd "$directory" && "$implementation" shred -v -x -n1 \
            --random-source=random target 2>progress)
    else
        (cd "$directory" && "$implementation" -v -x -n1 \
            --random-source=random target 2>progress)
    fi
    wait "$producer"
}
progress_case()
{
    slow_case "$gnu" gnu "$root/gnu-progress"
    slow_case "$rbox" rbox "$root/rbox-progress"
    cmp -s "$root/gnu-progress/progress" "$root/rbox-progress/progress" \
        && cmp -s "$root/gnu-progress/target" "$root/rbox-progress/target"
}
record timed-progress progress_case

echo "GNU shred adversarial: $pass pass, $fail fail"
((fail == 0))
