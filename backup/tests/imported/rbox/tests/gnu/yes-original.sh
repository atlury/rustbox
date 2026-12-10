#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original misc/yes.sh regression.
# Copyright (C) 2015-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ -f /etc/apk/repositories ]] || {
    echo "yes-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/yes.sh \
    && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-yes-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
for command in yes cat cmp head paste rm sed seq sleep timeout tr true uniq; do
    ln -s "$rbox" "$work/bin/$command"
done
cd "$work/run"

AWK=awk _RBOX_TEST_NATIVE_COREUTILS=yes \
PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=yes srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/sh \
timeout 60s /bin/bash "$source_root/tests/misc/yes.sh" --no-reexec 9>&2
