#!/usr/bin/env bash
# GNU Coreutils 9.11 chroot adversarial state/resource regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
rbox=$(realpath "$rbox")
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chroot
[[ -x $rbox && -x $gnu && $(id -u) == 0 ]] || exit 2

work=$(mktemp -d /tmp/rbox-chroot-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/cwd" "$work/not-root"

# GNU canonicalize_filename_mode(CAN_EXISTING) accepts a long but legal
# symlink expansion to the old root and rejects one beyond the kernel limit.
ln -s / "$work/link00"
for ((i=1; i<=45; i++)); do
    printf -v previous 'link%02d' "$((i - 1))"
    printf -v current 'link%02d' "$i"
    ln -s "$previous" "$work/$current"
done

pass=0 fail=0 case_number=0
compare()
{
    local cwd=$1 fd_limit=$2
    shift 2
    case_number=$((case_number + 1))
    set +e
    (ulimit -n "$fd_limit"; cd "$cwd" && exec -a chroot "$gnu" "$@") \
        >"$work/gnu.stdout" 2>"$work/gnu.stderr"
    local gnu_status=$?
    (ulimit -n "$fd_limit"; cd "$cwd" && "$rbox" chroot "$@") \
        >"$work/rbox.stdout" 2>"$work/rbox.stderr"
    local rbox_status=$?
    set -e
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$work/gnu.stdout" "$work/rbox.stdout" \
        && cmp -s "$work/gnu.stderr" "$work/rbox.stderr"; then
        pass=$((pass + 1))
    else
        printf 'FAIL chroot adversarial case=%d GNU=%d Rbox=%d argv=' \
            "$case_number" "$gnu_status" "$rbox_status"
        printf ' %q' "$@"
        printf '\nGNU stdout:\n'; sed -n '1,80p' "$work/gnu.stdout"
        printf 'GNU stderr:\n'; sed -n '1,80p' "$work/gnu.stderr"
        printf 'Rbox stdout:\n'; sed -n '1,80p' "$work/rbox.stdout"
        printf 'Rbox stderr:\n'; sed -n '1,80p' "$work/rbox.stderr"
        fail=$((fail + 1))
    fi
}

# Preserve the caller's working directory only for the canonical old root.
compare "$work/cwd" 32 --skip-chdir / /bin/pwd
compare "$work/cwd" 32 --skip-chdir /./../ /bin/pwd
compare "$work/cwd" 32 --skip-chdir "$work/link35" /bin/pwd
compare "$work/cwd" 32 --skip-chdir "$work/link45" /bin/pwd
compare "$work/cwd" 32 --skip-chdir "$work/not-root" /bin/true

# Exercise allocation and credential transitions with a large supplementary
# group vector under a small descriptor limit. Duplicate IDs are intentional:
# GNU preserves their order and passes them directly to setgroups.
groups=0
for ((i=1; i<4096; i++)); do groups+=,0; done
compare / 32 --userspec=0:0 --groups="$groups" / /bin/true

# Retain exact execvp status selection after the credential and root changes.
compare / 32 --userspec=0:0 --groups= / definitely-not-a-command
compare / 32 --userspec=0:0 --groups= / /tmp

echo "GNU chroot adversarial: $pass pass, $fail fail"
((fail == 0))
