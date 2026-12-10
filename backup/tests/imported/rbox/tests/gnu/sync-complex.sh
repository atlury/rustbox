#!/usr/bin/env bash
# GNU Coreutils 9.11 sync parser, descriptor, filesystem, and argv suite.
# Copyright (C) 1994-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_SYNC_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
root=$(mktemp -d /tmp/rbox-gnu-sync.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
: >"$fixture/file"
: >"$fixture/write"
chmod 0200 "$fixture/write"
ln -s file "$fixture/link"
mkfifo "$fixture/fifo"
pass=0 fail=0 cases=0
run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=sync \
        RBOX_GNU_RBOX="${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}" \
        RBOX_GNU_POSIXLY_CORRECT=$posix timeout 30s "$runner" sync "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL sync case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; echo; sed -n '1,140p' "$root/result"
    fi
}

run_case 0
run_case 0 -d
run_case 0 -f
run_case 0 -df
run_case 0 -fd
run_case 0 --data
run_case 0 --file-system
run_case 0 --d
run_case 0 --f
run_case 0 --file-s
run_case 0 "$fixture/file"
run_case 0 "$fixture/write"
run_case 0 "$fixture/dir"
run_case 0 "$fixture/link"
run_case 0 "$fixture/fifo"
run_case 0 -d "$fixture/file"
run_case 0 -d "$fixture/write"
run_case 0 -d "$fixture/dir"
run_case 0 -d "$fixture/fifo"
run_case 0 -f "$fixture/file"
run_case 0 -f "$fixture/dir"
run_case 0 "$fixture/missing" "$fixture/file" "$fixture/missing2"
run_case 0 "$fixture/file" -d
run_case 0 "$fixture/file" -f
run_case 0 -- "$fixture/file" -d
run_case 0 --help
run_case 0 --version
run_case 0 --h
run_case 0 --v
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --data=x
run_case 0 --file-system=x
run_case 0 --unknown
run_case 0 -x
run_case 0 -dx
run_case 0 -
run_case 1 "$fixture/file" -d
run_case 1 "$fixture/file" -f
run_case 1 "$fixture/file" --help
run_case 1 --data "$fixture/file"
run_case 1 -- "$fixture/file" -d

rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/sync
mkdir "$root/gnu-bin"; ln -s "$gnu" "$root/gnu-bin/sync"
for argument in --help --version; do
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C sync "$argument" \
        >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" sync "$argument" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL sync /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(-d -f -dd -ff -df -fd -dx -xd --data --d --file-system --f
    --file-s --data=x --file-system=x --help --version --help=x --version=x
    --unknown -x -xy -- - '' "$fixture/file" "$fixture/write" "$fixture/dir"
    "$fixture/link" "$fixture/fifo" "$fixture/missing")
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 8; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'sync complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
