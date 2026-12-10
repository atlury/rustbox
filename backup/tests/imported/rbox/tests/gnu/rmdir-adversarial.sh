#!/usr/bin/env bash
# GNU Coreutils 9.11 rmdir depth/resource/symlink differential regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

gnu_rmdir=${RBOX_GNU_RMDIR:-/opt/gnu/coreutils-9.11/bin/rmdir}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
depth=${RBOX_GNU_RMDIR_DEPTH:-1800}
[[ -x $gnu_rmdir && -x $rbox && $depth =~ ^[0-9]+$ && $depth -ge 1 && $depth -le 1900 ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-rmdir-adversarial.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$root" 2>/dev/null || :; rm -rf -- "$root"' EXIT HUP INT TERM
components=$(printf 'd/%.0s' $(seq 1 "$depth"))
mkdir -p "$root/deep.gnu/$components" "$root/deep.rbox/$components"

set +e
(cd "$root/deep.gnu" && ulimit -n 32 && exec -a rmdir "$gnu_rmdir" -p "${components%/}") \
    >"$root/deep.gnu.out" 2>"$root/deep.gnu.err"
gnu_status=$?
(cd "$root/deep.rbox" && ulimit -n 32 && "$rbox" rmdir -p "${components%/}") \
    >"$root/deep.rbox.out" 2>"$root/deep.rbox.err"
rbox_status=$?
set -e

if [[ $gnu_status != "$rbox_status" ]] \
    || ! cmp -s "$root/deep.gnu.out" "$root/deep.rbox.out" \
    || ! cmp -s "$root/deep.gnu.err" "$root/deep.rbox.err" \
    || ! diff --no-dereference -r "$root/deep.gnu" "$root/deep.rbox" >/dev/null; then
    echo "GNU rmdir adversarial depth: fail (GNU=$gnu_status Rbox=$rbox_status depth=$depth)" >&2
    diff -u "$root/deep.gnu.err" "$root/deep.rbox.err" || :
    exit 1
fi
echo "GNU rmdir adversarial depth: pass (depth=$depth nofile=32)"

mkdir -p "$root/edges.gnu/parent/leaf" "$root/edges.rbox/parent/leaf"
printf keep >"$root/edges.gnu/parent/sibling"
printf keep >"$root/edges.rbox/parent/sibling"
mkdir "$root/edges.gnu/target" "$root/edges.rbox/target"
ln -s target "$root/edges.gnu/link"
ln -s target "$root/edges.rbox/link"

run_edge()
{
    local label=$1
    shift
    set +e
    (cd "$root/edges.gnu" && exec -a rmdir "$gnu_rmdir" "$@") \
        >"$root/$label.gnu.out" 2>"$root/$label.gnu.err"
    gnu_status=$?
    (cd "$root/edges.rbox" && "$rbox" rmdir "$@") \
        >"$root/$label.rbox.out" 2>"$root/$label.rbox.err"
    rbox_status=$?
    set -e
    if [[ $gnu_status != "$rbox_status" ]] \
        || ! cmp -s "$root/$label.gnu.out" "$root/$label.rbox.out" \
        || ! cmp -s "$root/$label.gnu.err" "$root/$label.rbox.err" \
        || ! diff --no-dereference -r "$root/edges.gnu" "$root/edges.rbox" >/dev/null; then
        echo "GNU rmdir adversarial $label: fail (GNU=$gnu_status Rbox=$rbox_status)" >&2
        diff -u "$root/$label.gnu.err" "$root/$label.rbox.err" || :
        exit 1
    fi
}

run_edge parent-stop -p parent/leaf
run_edge symlink-slash link/
echo "GNU rmdir adversarial edge cases: 2 pass"
