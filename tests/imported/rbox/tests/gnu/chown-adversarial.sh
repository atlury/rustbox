#!/usr/bin/env bash
# Shared GNU Coreutils 9.11 chgrp/chown traversal adversarial regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chgrp
[[ -x $rbox && -x $gnu ]] || exit 2

work=$(mktemp -d /tmp/rbox-chown-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/gnu" "$work/rbox"

make_deep_tree()
{
    local root=$1 name i
    cd "$root"
    for ((i=1; i<=530; i++)); do
        printf -v name 'd%06d' "$i"
        mkdir "$name"
        cd "$name"
    done
    : >leaf
}

make_deep_tree "$work/gnu"
make_deep_tree "$work/rbox"

# The complete operand is longer than PATH_MAX below level 456. Both programs
# must finish under a 64-descriptor limit, proving component-wise openat
# traversal rather than full-path syscalls or one descriptor retained per level.
set +e
(ulimit -n 64; cd "$work/gnu" && "$gnu" -R 1 d000001) \
    >"$work/gnu.stdout" 2>"$work/gnu.stderr"
gnu_status=$?
(ulimit -n 64; cd "$work/rbox" && "$rbox" chgrp -R 1 d000001) \
    >"$work/rbox.stdout" 2>"$work/rbox.stderr"
rbox_status=$?
set -e

pass=0 fail=0
if [[ $gnu_status == 0 && $rbox_status == 0 ]] \
    && cmp -s "$work/gnu.stdout" "$work/rbox.stdout" \
    && cmp -s "$work/gnu.stderr" "$work/rbox.stderr" \
    && ! find "$work/gnu" -mindepth 1 ! -gid 1 -print -quit | grep -q . \
    && ! find "$work/rbox" -mindepth 1 ! -gid 1 -print -quit | grep -q .; then
    pass=$((pass + 1))
else
    echo "FAIL deep low-descriptor traversal GNU=$gnu_status Rbox=$rbox_status"
    fail=$((fail + 1))
fi

echo "GNU chown-family adversarial: $pass pass, $fail fail"
((fail == 0))
