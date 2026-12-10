#!/usr/bin/env bash
# GNU Coreutils 9.11 rm depth/resource-limit differential regression.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

gnu_rm=${RBOX_GNU_RM:-/opt/gnu/coreutils-9.11/bin/rm}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
depth=${RBOX_GNU_RM_DEPTH:-1800}
[[ -x $gnu_rm && -x $rbox && $depth =~ ^[0-9]+$ && $depth -ge 1 && $depth -le 1900 ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-rm-depth.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$root" 2>/dev/null || :; rm -rf -- "$root"' EXIT HUP INT TERM
components=$(printf 'd/%.0s' $(seq 1 "$depth"))
mkdir -p "$root/gnu/$components" "$root/rbox/$components"
printf 'leaf\n' >"$root/gnu/${components}leaf"
printf 'leaf\n' >"$root/rbox/${components}leaf"

set +e
(ulimit -n 32; exec -a rm "$gnu_rm" -r "$root/gnu") >"$root/gnu.out" 2>"$root/gnu.err"
gnu_status=$?
(ulimit -n 32; "$rbox" rm -r "$root/rbox") >"$root/rbox.out" 2>"$root/rbox.err"
rbox_status=$?
set -e

if [[ $gnu_status != "$rbox_status" ]] \
    || ! cmp -s "$root/gnu.out" "$root/rbox.out" \
    || ! cmp -s "$root/gnu.err" "$root/rbox.err" \
    || [[ -e $root/gnu || -e $root/rbox ]]; then
    echo "GNU rm adversarial depth: fail (GNU=$gnu_status Rbox=$rbox_status depth=$depth)" >&2
    diff -u "$root/gnu.err" "$root/rbox.err" || :
    exit 1
fi

echo "GNU rm adversarial depth: pass (depth=$depth nofile=32)"

if id nobody >/dev/null 2>&1; then
    chmod 755 "$root"
    mkdir -p "$root/inaccessible-gnu/noaccess" "$root/inaccessible-gnu/tree/sub"
    mkdir -p "$root/inaccessible-rbox/noaccess" "$root/inaccessible-rbox/tree/sub"
    printf 'leaf\n' >"$root/inaccessible-gnu/tree/sub/file"
    printf 'leaf\n' >"$root/inaccessible-rbox/tree/sub/file"
    mkdir "$root/bin"
    cp "$rbox" "$root/bin/rbox"
    chmod 755 "$root/bin" "$root/bin/rbox"
    chown -R nobody:nogroup "$root/inaccessible-gnu" "$root/inaccessible-rbox"
    set +e
    runuser -u nobody -- bash -c \
        'cd "$1/noaccess" && chmod 0 . && exec -a rm "$2" -r "$1/tree"' \
        bash "$root/inaccessible-gnu" "$gnu_rm" \
        >"$root/inaccessible-gnu.out" 2>"$root/inaccessible-gnu.err"
    gnu_status=$?
    runuser -u nobody -- sh -c \
        'cd "$1/noaccess" && chmod 0 . && "$2" rm -r "$1/tree"' \
        sh "$root/inaccessible-rbox" "$root/bin/rbox" \
        >"$root/inaccessible-rbox.out" 2>"$root/inaccessible-rbox.err"
    rbox_status=$?
    set -e
    if [[ $gnu_status != "$rbox_status" ]] \
        || ! cmp -s "$root/inaccessible-gnu.out" "$root/inaccessible-rbox.out" \
        || ! cmp -s "$root/inaccessible-gnu.err" "$root/inaccessible-rbox.err" \
        || [[ -e $root/inaccessible-gnu/tree || -e $root/inaccessible-rbox/tree ]]; then
        echo "GNU rm inaccessible-cwd fallback: fail (GNU=$gnu_status Rbox=$rbox_status)" >&2
        diff -u "$root/inaccessible-gnu.err" "$root/inaccessible-rbox.err" || :
        exit 1
    fi
    echo "GNU rm inaccessible-cwd fallback: pass (unprivileged nonempty absolute tree)"
fi
