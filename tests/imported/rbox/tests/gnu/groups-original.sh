#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original groups regression directory.
# Copyright (C) 2007-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ -f /etc/apk/repositories ]] || { echo "groups-original: chroot required" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/groups/groups-dash.sh && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-groups-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/groups"
ln -s "$rbox" "$work/build/src/groups"
pass=0 skip=0 fail=0
for name in groups-dash groups-process-all groups-version; do
    mkdir "$work/$name"; cd "$work/$name"
    set +e
    AWK=awk _RBOX_TEST_NATIVE_COREUTILS=groups \
    PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
    built_programs=groups srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
    timeout 30s /bin/bash "$source_root/tests/groups/$name.sh" --no-reexec 9>&2 \
        >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            fail=$((fail + 1)); echo "GNU groups original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout; sed -n '1,180p' stderr >&2
            ;;
    esac
done
echo "GNU groups original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
