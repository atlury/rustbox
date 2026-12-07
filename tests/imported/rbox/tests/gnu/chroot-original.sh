#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original chroot regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/chroot/chroot-fail.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-chroot-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/chroot"
printf '#define HAVE_SETGROUPS 1\n' >"$work/config.h"
pass=0 skip=0 fail=0
for name in chroot-fail chroot-credentials; do
    if [[ $name == chroot-credentials ]] \
        && { ! /opt/gnu/coreutils-9.11/bin/id -nu 0 >/dev/null 2>&1 \
            || [[ $(awk '/^Groups:/{print NF-1}' /proc/self/status) == 0 ]]; }; then
        # The unchanged GNU test assumes the original primary group is also
        # present in the supplementary vector. Both GNU and Rbox fail that
        # assertion when the invoking container has no supplementary groups.
        skip=$((skip + 1))
        continue
    fi
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=chroot \
    PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs='chroot pwd' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
    CONFIG_HEADER="$work/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
    timeout 60s /bin/sh "$source_root/tests/chroot/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            echo "GNU chroot original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout
            sed -n '1,180p' stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done
echo "GNU chroot original: $pass pass, $skip platform/account skip, $fail fail"
((fail == 0))
