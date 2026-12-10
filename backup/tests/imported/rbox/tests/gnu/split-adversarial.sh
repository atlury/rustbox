#!/usr/bin/env bash
# Adversarial resource, streaming, filter, suffix, and binary split comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
root=$(mktemp -d /tmp/rbox-split-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"

dd if=/dev/zero of="$fixture/large" bs=1048576 count=8 status=none
printf '\nend\n' >>"$fixture/large"
for ((number=1; number<=1200; number++)); do printf '%08d payload\n' "$number"; done >"$fixture/lines"
for ((number=1; number<=10000; number++)); do printf '%d\n' "$number"; done >"$fixture/round"
printf 'a\0b\xffc\0\0tail' >"$fixture/binary"

pass=0
run_case()
{
    local label=$1 stdin=$2 memory_limit=$3 descriptor_limit=$4; shift 4
    local result=$root/$label.log
    if (
        ((memory_limit == 0)) || ulimit -v "$memory_limit"
        ((descriptor_limit == 0)) || ulimit -n "$descriptor_limit"
        RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_RBOX="$rbox" \
            RBOX_GNU_NATIVE=split RBOX_GNU_FIXTURE="$fixture" \
            RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_STDIN="$fixture/$stdin" \
            "$runner" split "$@"
    ) >"$result" 2>&1; then
        pass=$((pass + 1))
    else
        echo "FAIL split adversarial $label" >&2
        sed -n '1,320p' "$result" >&2
        exit 1
    fi
}

# Large unterminated records force repeated buffer growth under a hard limit.
run_case large-record large 65536 0 -C4096 - big-
# More than aa..zz verifies automatic alphabetic suffix widening and ordering.
run_case suffix-growth lines 65536 0 -l1 lines many-
# Round-robin output repeatedly reopens 64 files under a tight descriptor cap.
run_case low-fd-round-robin round 98304 24 -n r/64 - rr-
# A non-seekable stdin exercises the secure unlinked temporary spool path.
run_case sized-stdin lines 65536 0 -n l/17 - spool-
# Early filter closure must ignore EPIPE, reap every child, and preserve output.
run_case filter-epipe large 98304 0 -b4096 '--filter=head -c 1 >"$FILE"' - filter-
# NUL records, invalid UTF-8 and an unterminated tail remain byte-exact.
run_case binary binary 65536 0 -t\0 -n r/3 - bin-

echo "GNU split adversarial: $pass pass, 0 fail"
