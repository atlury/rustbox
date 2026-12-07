#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original chown regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

rbox=${RBOX_GNU_RBOX:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/chown/basic.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-chown-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/chown"
pass=0 skip=0 fail=0
for name in basic deref preserve-root separator; do
    if [[ $name == basic ]] && ! /opt/gnu/coreutils-9.11/bin/id -nu 0 >/dev/null 2>&1; then
        skip=$((skip + 1))
        continue
    fi
    if [[ $name == separator ]] \
        && ! /opt/gnu/coreutils-9.11/bin/id -un >/dev/null 2>&1; then
        skip=$((skip + 1))
        continue
    fi
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=chown \
    PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs='chown chgrp chmod' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
    CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
    timeout 60s /bin/sh "$source_root/tests/chown/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            echo "GNU chown original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout
            sed -n '1,180p' stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done
echo "GNU chown original: $pass pass, $skip platform/account skip, $fail fail"
((fail == 0))
