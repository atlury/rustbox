#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original chmod regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/chmod/octal.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-chmod-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/chmod"
pass=0 skip=0 fail=0
for name in c-option equal-x equals ignore-symlink inaccessible no-x octal \
    only-op partial-fail setgid silent symlinks thru-dangling umask-x usage; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=chmod \
    PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs=chmod srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
    CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
    timeout 60s /bin/sh "$source_root/tests/chmod/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            echo "GNU chmod original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout
            sed -n '1,180p' stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done
echo "GNU chmod original: $pass pass, $skip platform/account skip, $fail fail"
((fail == 0))
