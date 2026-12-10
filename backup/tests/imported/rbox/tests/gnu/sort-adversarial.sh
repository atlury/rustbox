#!/usr/bin/env bash
# Adversarial record-size, external-merge, descriptor, compression, and byte tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/sort
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-sort-adversarial.XXXXXX)
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
mkdir "$root/gnu" "$root/rbox"
pass=0 fail=0

record()
{
    local name=$1
    shift
    if "$@"; then pass=$((pass + 1));
    else printf 'FAIL sort adversarial: %s\n' "$name"; fail=$((fail + 1)); fi
}

compare_input()
{
    local input=$1
    shift
    local gs=0 rs=0
    (cd "$root/gnu"; ulimit -v 65536; timeout 45 env -i HOME=/tmp PATH=/usr/bin:/bin \
        LC_ALL=C TZ=UTC0 "$gnu" "$@") <"$input" >"$root/gnu.out" 2>"$root/gnu.err" || gs=$?
    (cd "$root/rbox"; ulimit -v 65536; timeout 45 env -i HOME=/tmp PATH=/usr/bin:/bin \
        LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=sort "$rbox" sort "$@") \
        <"$input" >"$root/rbox.out" 2>"$root/rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"
}

# One record substantially larger than the configured memory chunk exercises
# GNU's grow-one-record rule without allocating in proportion to an unchecked
# length field.
head -c 1200000 /dev/zero | tr '\0' z >"$root/long"
printf '\na\n' >>"$root/long"
record long-record compare_input "$root/long" -S1K

# A high duplicate ratio attacks comparator consistency and -u ownership while
# forcing many external chunks under a tight virtual-memory ceiling.
awk 'BEGIN { for (i=100000; i>0; --i) print i%97 }' >"$root/duplicates"
record duplicate-pressure compare_input "$root/duplicates" -u -n -S8K --parallel=2

# Compressor processes repeatedly cross EOF and child-wait boundaries. The
# transform is self-inverse and the tiny chunk size forces both directions.
for side in gnu rbox; do
    printf '#!/bin/sh\ntr 41 14\n' >"$root/$side/compressor"
    chmod 755 "$root/$side/compressor"
done
seq -w 30000 | tac >"$root/reverse"
record compressed-external-merge compare_input "$root/reverse" \
    --compress-program=./compressor -S2K --batch-size=4

# Merge fan-in must respect a low descriptor ceiling and recursively merge
# batches rather than leaking descriptors or dropping records.
for side in gnu rbox; do
    for index in $(seq -w 1 48); do printf '%s\n' "$index" >"$root/$side/m$index"; done
done
merge_low_fd()
{
    local gs=0 rs=0
    (cd "$root/gnu"; ulimit -n 16; timeout 30 "$gnu" -m --batch-size=8 m*) \
        >"$root/gnu.out" 2>"$root/gnu.err" || gs=$?
    (cd "$root/rbox"; ulimit -n 16; timeout 30 env _RBOX_TEST_NATIVE_COREUTILS=sort \
        "$rbox" sort -m --batch-size=8 m*) >"$root/rbox.out" 2>"$root/rbox.err" || rs=$?
    [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"
}
record low-fd-recursive-merge merge_low_fd

# Deterministic arbitrary bytes, embedded NULs, and an unterminated final
# record exercise byte transparency independently of UTF-8 validity.
awk 'BEGIN { for (i=0; i<65536; ++i) printf "%c", (i*73+19)%256 }' >"$root/bytes"
record arbitrary-byte-records compare_input "$root/bytes" -z -r -S4K

printf 'GNU sort adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
