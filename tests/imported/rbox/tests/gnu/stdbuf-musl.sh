#!/usr/bin/env bash
# Verify a musl-targeted Rbox/libstdbuf pair with a dynamically linked musl command.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/x86_64-unknown-linux-musl/release/rbox}
cc=${RBOX_GNU_MUSL_CC:-x86_64-linux-musl-gcc}
[[ -x $rbox ]] || exit 2
command -v "$cc" >/dev/null || exit 77

root=$(mktemp -d /tmp/rbox-stdbuf-musl.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
"$cc" -O2 "$script_dir/stdbuf-musl-probe.c" -o "$root/probe"
file "$root/probe" | grep -Fq 'interpreter /lib/ld-musl-x86_64.so.1' || exit 2

_RBOX_TEST_NATIVE_COREUTILS=stdbuf "$rbox" stdbuf -o0 "$root/probe" >"$root/output"
printf 'one\ntwo\n' >"$root/expected"
cmp "$root/expected" "$root/output"

mkfifo "$root/fifo"
dd bs=4 count=1 if="$root/fifo" of="$root/first" status=none &
reader=$!
_RBOX_TEST_NATIVE_COREUTILS=stdbuf "$rbox" stdbuf -oL "$root/probe" >"$root/fifo" &
producer=$!
wait "$reader"
printf 'one\n' >"$root/expected-first"
cmp "$root/expected-first" "$root/first"
producer_status=0
wait "$producer" || producer_status=$?
[[ $producer_status == 0 || $producer_status == 141 ]]

echo 'GNU stdbuf musl-runtime verification: 2 pass, 0 fail'
