#!/usr/bin/env bash
# GNU Coreutils 9.11 chmod traversal adversarial regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
rbox=$(realpath "$rbox")
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chmod
[[ -x $rbox && -x $gnu ]] || exit 2

work=$(mktemp -d /tmp/rbox-chmod-adversarial.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$work" 2>/dev/null || :; rm -rf "$work"' EXIT HUP INT TERM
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

# Below level 456 the displayed pathname exceeds PATH_MAX. A 64-fd limit also
# proves that traversal neither submits whole deep paths to the kernel nor
# retains one directory descriptor per level.
set +e
(ulimit -n 64; cd "$work/gnu" && "$gnu" -R u=rwX,go=rX d000001) \
    >"$work/gnu.stdout" 2>"$work/gnu.stderr"
gnu_status=$?
(ulimit -n 64; cd "$work/rbox" && "$rbox" chmod -R u=rwX,go=rX d000001) \
    >"$work/rbox.stdout" 2>"$work/rbox.stderr"
rbox_status=$?
set -e

deep_mode()
{
    local root=$1 name i
    cd "$root"
    [[ $(stat -c %a .) == 755 ]] || return 1
    for ((i=2; i<=530; i++)); do
        printf -v name 'd%06d' "$i"
        cd "$name" || return 1
        [[ $(stat -c %a .) == 755 ]] || return 1
    done
    [[ $(stat -c %a leaf) == 644 ]]
}

pass=0 fail=0
if [[ $gnu_status == 0 && $rbox_status == 0 ]] \
    && cmp -s "$work/gnu.stdout" "$work/rbox.stdout" \
    && cmp -s "$work/gnu.stderr" "$work/rbox.stderr" \
    && deep_mode "$work/gnu/d000001" \
    && deep_mode "$work/rbox/d000001"; then
    pass=$((pass + 1))
else
    echo "FAIL deep low-descriptor traversal GNU=$gnu_status Rbox=$rbox_status"
    fail=$((fail + 1))
fi

echo "GNU chmod adversarial: $pass pass, $fail fail"
((fail == 0))
