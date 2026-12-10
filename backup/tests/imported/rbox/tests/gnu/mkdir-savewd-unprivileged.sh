#!/usr/bin/env bash
# Exercise GNU savewd's unreadable-CWD traversal and restoration states as a
# real unprivileged user.  Rbox must match those results without changing its
# process CWD or relying on GNU's fork-based restoration machinery.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb

gnu=${RBOX_GNU_MKDIR:-/opt/gnu/coreutils-9.11/bin/mkdir}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
uid=${RBOX_GNU_UNPRIVILEGED_UID:-65534}
gid=${RBOX_GNU_UNPRIVILEGED_GID:-65534}

if [[ $(id -u) != 0 ]]; then
    echo "GNU mkdir savewd: root prerequisite skip"
    exit 77
fi
[[ -x $gnu && -x $rbox && $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || exit 2
command -v setpriv >/dev/null || exit 77

work=$(mktemp -d /tmp/rbox-mkdir-savewd.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$work" 2>/dev/null || :; rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/gnu-bin" "$work/rbox-bin"
cp "$gnu" "$work/gnu-bin/mkdir"
cp "$rbox" "$work/rbox-bin/mkdir"
chmod 755 "$work" "$work/gnu-bin" "$work/rbox-bin" \
    "$work/gnu-bin/mkdir" "$work/rbox-bin/mkdir"

run_side()
{
    local side=$1 root path
    root=$work/$side
    mkdir "$root"
    chown "$uid:$gid" "$root"
    if [[ $side == gnu ]]; then
        path=$work/gnu-bin:/usr/bin:/bin
    else
        path=$work/rbox-bin:/usr/bin:/bin
    fi
    setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        env PATH="$path" _RBOX_TEST_NATIVE_COREUTILS=mkdir \
        bash -c '
            cd "$1" || exit 99
            mkdir no-access no-acce2s
            mkdir -p no-acce3s/d
            initial=$(pwd)

            # The first relative operand must fail after the absolute operand
            # succeeds; it must not be created below the changed CWD.
            (cd no-access && chmod 0 . &&
                mkdir -p "$initial/a/b" u/v) 2>/dev/null
            first=$?

            # An absolute following operand does not require restoration.
            (cd no-acce2s && chmod 0 . &&
                mkdir -p "$initial/b/b" "$initial/z") 2>/dev/null
            second=$?

            # When the CWD cannot be opened, savewd delegates the segment to a
            # child, restores in the parent, and resumes the final relative.
            (cd no-acce3s/d && chmod a-r . && chmod a-rx .. &&
                mkdir -p a/b "$initial/b/c" d/e) 2>/dev/null
            third=$?

            chmod -R u+rwx "$initial"
            printf "%s %s %s\n" "$first" "$second" "$third"
        ' bash "$root" >"$work/$side.status" 2>"$work/$side.stderr"
    find "$root" -mindepth 1 -printf '%P\t%y\t%m\n' | LC_ALL=C sort \
        >"$work/$side.tree"
}

run_side gnu
run_side rbox

cmp "$work/gnu.status" "$work/rbox.status"
cmp "$work/gnu.stderr" "$work/rbox.stderr"
cmp "$work/gnu.tree" "$work/rbox.tree"
[[ $(<"$work/rbox.status") == '1 0 0' ]]
echo "GNU mkdir savewd: unreadable-CWD fork/restoration states pass"
