#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original runcon regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ -f /etc/apk/repositories ]] || exit 2
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/runcon/runcon-no-reorder.sh ]] || exit 2
work=$(mktemp -d /tmp/rbox-runcon-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/runcon"
pass=0 skip=0 fail=0
for name in runcon-no-reorder runcon-compute; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=runcon \
    PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs='runcon' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
    CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
    /bin/sh "$source_root/tests/runcon/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) echo "GNU runcon original: $name failed (status=$status)" >&2
           sed -n '1,160p' stdout; sed -n '1,160p' stderr >&2
           fail=$((fail + 1)) ;;
    esac
done
echo "GNU runcon original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
