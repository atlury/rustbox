#!/usr/bin/env bash
# Resource-lifetime, hostile-name, repeated-input, and overflow checks for sum.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_SUM:-/opt/gnu/coreutils-9.11/bin/sum}
[[ -x $rbox && -x $gnu ]] || exit 2

root=$(mktemp -d /tmp/rbox-sum-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
printf 'stdin\0payload\n' >"$root/stdin"
printf 'alpha\0beta\n' >"$root/regular"
odd=$'odd\xffname'
newline=$'line\nbreak'
printf x >"$root/$odd"
printf y >"$root/$newline"
for ((index = 0; index < 256; index++)); do printf z >"$root/file-$index"; done
pass=0
fail=0

compare() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    (cd "$root" && "$gnu" "$@") <"$root/stdin" >"$root/g.out" 2>"$root/g.err"; gs=$?
    (cd "$root" && _RBOX_TEST_NATIVE_COREUTILS=sum "$rbox" sum "$@") \
        <"$root/stdin" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL sum adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

compare 'stdin with embedded NUL' -
compare 'repeated stdin consumes the stream only once' -s - -
compare 'procfd operand shares the supplied input stream' /proc/self/fd/0
compare 'non-UTF-8 filename remains byte exact' "$odd"
compare 'newline filename is emitted literally' "$newline"
compare 'directory read error and later success preserve aggregate status' . regular

files=()
for ((index = 0; index < 256; index++)); do files+=("file-$index"); done
compare '256 sequential files do not leak descriptors' "${files[@]}"

long=$(printf '%8192s' '')
long=${long// /x}
compare '8 KiB missing filename diagnostic remains bounded' "$long"

echo "GNU sum adversarial: $pass pass, $fail fail"
((fail == 0))
