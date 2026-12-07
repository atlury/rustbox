#!/usr/bin/env bash
# Security, ownership, hostile-argument, and terminal-state checks for stty.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TERM=dumb TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_STTY:-/opt/gnu/coreutils-9.11/bin/stty}
pty=${RBOX_GNU_STTY_PTY:-/tmp/rbox-stty-pty}
[[ -x $rbox && -x $gnu && -x $pty ]] || exit 2

root=$(mktemp -d /tmp/rbox-stty-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/native"
ln -s "$rbox" "$root/native/stty"
native=$root/native/stty
pass=0
fail=0

compare() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    RBOX_GNU_STTY_STATE="$gnu" "$pty" "$gnu" "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    RBOX_GNU_STTY_STATE="$gnu" _RBOX_TEST_NATIVE_COREUTILS=stty \
        "$pty" "$native" "$@" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL stty adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

compare 'maximum numeric speed and dimension values' \
    ispeed 4294967295 ospeed 4294967295 rows 2147483647 columns 2147483647
compare 'malformed saved-state parser remains bounded' \
    '1:2:3:4:5:6:7:8:9:a:b:c:d:e:f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f:10000000000000000'
compare 'non-UTF-8 invalid setting diagnostics are byte exact' $'bad\xffsetting'
compare 'conflicting styles with hostile trailing operands' -ag --file=/dev/tty --file=/dev/tty raw
compare 'post-setting kernel validation covers parity rejection' ---debug parenb cs7
compare 'control characters cover full byte range' intr 255 quit 0 erase 128 kill 127

many=()
for ((index = 0; index < 512; index++)); do
    if ((index % 2)); then many+=(echo); else many+=(-echo); fi
done
compare '512 repeated settings stay linear and ownership-safe' "${many[@]}"

long=$(printf '%8192s' '')
long=${long// /x}
compare '8 KiB invalid argument remains bounded and byte exact' "$long"

echo "GNU stty adversarial: $pass pass, $fail fail"
((fail == 0))
