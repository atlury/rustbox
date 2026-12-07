#!/usr/bin/env bash
# GNU Coreutils 9.11 rm close_stdout/write-error differential checks.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

gnu_rm=${RBOX_GNU_RM:-/opt/gnu/coreutils-9.11/bin/rm}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
[[ -x $gnu_rm && -x $rbox && -e /dev/full ]] || exit 77

root=$(mktemp -d /tmp/rbox-gnu-rm-write.XXXXXX) || exit 2
trap 'chmod -R u+rwx "$root" 2>/dev/null || :; rm -rf -- "$root"' EXIT HUP INT TERM
pass=0 fail=0

run_case()
{
    local label=$1
    shift
    mkdir "$root/$label.gnu" "$root/$label.rbox"
    : >"$root/$label.gnu/file"
    : >"$root/$label.rbox/file"
    set +e
    (cd "$root/$label.gnu" && "$gnu_rm" "$@" >/dev/full 2>"$root/$label.gnu.stderr")
    local gnu_status=$?
    (cd "$root/$label.rbox" && "$rbox" rm "$@" >/dev/full 2>"$root/$label.rbox.stderr")
    local rbox_status=$?
    set -e
    local gnu_exists=0 rbox_exists=0
    [[ -e $root/$label.gnu/file ]] && gnu_exists=1
    [[ -e $root/$label.rbox/file ]] && rbox_exists=1
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$root/$label.gnu.stderr" "$root/$label.rbox.stderr" \
        && [[ $gnu_exists == "$rbox_exists" ]]; then
        pass=$((pass + 1))
    else
        echo "GNU rm write-error: $label failed (GNU=$gnu_status Rbox=$rbox_status)" >&2
        diff -u "$root/$label.gnu.stderr" "$root/$label.rbox.stderr" || :
        fail=$((fail + 1))
    fi
}

run_case verbose -v file
run_case help --help
run_case version --version

echo "GNU rm write-error: $pass pass, $fail fail"
((fail == 0))
