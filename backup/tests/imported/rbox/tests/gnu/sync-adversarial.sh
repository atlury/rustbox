#!/usr/bin/env bash
# Resource-lifetime, hostile-name, fallback-open, and error checks for sync.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_SYNC:-/opt/gnu/coreutils-9.11/bin/sync}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-sync-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
: >"$root/regular"
odd=$'odd\xffname'
newline=$'line\nbreak'
: >"$root/$odd"
: >"$root/$newline"
mkfifo "$root/fifo"
for ((index = 0; index < 256; index++)); do : >"$root/file-$index"; done
pass=0 fail=0

compare() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    timeout 30s "$gnu" "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    timeout 30s env _RBOX_TEST_NATIVE_COREUTILS=sync "$rbox" sync "$@" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL sync adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

compare 'non-UTF-8 filename diagnostic remains byte exact' -d "$root/$odd"
compare 'newline filename diagnostic remains literal' -d "$root/$newline"
compare 'FIFO open never blocks and sync error is exact' "$root/fifo"
compare 'data and filesystem conflict precedes operand access' -df "$root/missing"
compare 'missing operands do not stop later synchronization' "$root/missing1" "$root/regular" "$root/missing2"
compare 'procfd pipe reports the same synchronization error' /proc/self/fd/0

files=()
for ((index = 0; index < 256; index++)); do files+=("$root/file-$index"); done
compare '256 sequential files do not leak descriptors' "${files[@]}"

long=$(printf '%8192s' '')
long=${long// /x}
compare '8 KiB missing filename remains bounded' "$long"

echo "GNU sync adversarial: $pass pass, $fail fail"
((fail == 0))
