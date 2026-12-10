#!/usr/bin/env bash
# Security, resource-lifetime, exec-status, and hostile-input checks for stdbuf.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
[[ -x $rbox && -x $runner ]] || exit 2

root=$(mktemp -d /tmp/rbox-stdbuf-adversarial.XXXXXX)
trap 'rm -rf "$root" /tmp/.rbox-libstdbuf.0123456789abcdef' EXIT HUP INT TERM
pass=0
fail=0
record() {
    local name=$1
    shift
    if "$@"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL stdbuf adversarial: $name"
    fi
}

private=/tmp/.rbox-libstdbuf.0123456789abcdef
printf 'must survive\n' >"$private"
record 'inherited cleanup path cannot delete a file' \
    env _RBOX_STDBUF_PATH="$private" _RBOX_TEST_NATIVE_COREUTILS=stdbuf \
    "$rbox" stdbuf -o0 /bin/true
record 'inherited cleanup target survived' test -f "$private"

record 'private loader variables are removed before command main' \
    env _RBOX_STDBUF_PATH="$private" _RBOX_STDBUF_FD=1 \
    _RBOX_TEST_NATIVE_COREUTILS=stdbuf "$rbox" stdbuf -o0 /bin/sh -c \
    'test -z "${_RBOX_STDBUF_PATH+x}" && test -z "${_RBOX_STDBUF_FD+x}"'

_RBOX_TEST_NATIVE_COREUTILS=stdbuf "$rbox" stdbuf -o0 /bin/sh -c \
    'for descriptor in /proc/self/fd/*; do readlink "$descriptor" 2>/dev/null || :; done' \
    >"$root/descriptors"
record 'embedded memfd is closed by the preload constructor' \
    bash -c '! grep -Fq rbox-libstdbuf "$1"' bash "$root/descriptors"

arguments=()
for ((index = 0; index < 4000; index++)); do arguments+=("argument-$index"); done
record 'four thousand command arguments retain ownership through exec' \
    env _RBOX_TEST_NATIVE_COREUTILS=stdbuf "$rbox" stdbuf -o0 /bin/true "${arguments[@]}"

record 'signal exit semantics match GNU execvp behavior' \
    env RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stdbuf RBOX_GNU_RBOX="$rbox" \
    "$runner" stdbuf -o0 /bin/sh -c 'kill -QUIT $$'
record 'repeated modes use the final setting' \
    env RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stdbuf RBOX_GNU_RBOX="$rbox" \
    "$runner" stdbuf -o0 -oL -e0 /bin/echo final-mode
record 'large allocation failure diagnostic is byte-identical' \
    env RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stdbuf RBOX_GNU_RBOX="$rbox" \
    "$runner" stdbuf -o9223372036854775808 /bin/true
record 'missing executable returns 127 byte-identically' \
    env RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stdbuf RBOX_GNU_RBOX="$rbox" \
    "$runner" stdbuf -o0 definitely-missing-rbox-stdbuf-command

echo "GNU stdbuf adversarial: $pass pass, $fail fail"
((fail == 0))
