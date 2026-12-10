#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original cat regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

rbox=${RBOX_GNU_RBOX:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/cat/cat-E.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-cat-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/cat"
pass=0 skip=0 fail=0
for name in cat-E cat-buf cat-proc cat-self splice; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    AWK=awk _RBOX_TEST_NATIVE_COREUTILS=cat \
    PATH="$work/src:/opt/build/coreutils-9.11-single/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs=cat srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
    CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
    timeout 45s /bin/sh "$source_root/tests/cat/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            echo "GNU cat original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout
            sed -n '1,180p' stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done
echo "GNU cat original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
