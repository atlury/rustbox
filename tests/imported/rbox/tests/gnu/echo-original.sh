#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original misc/echo.sh regression.
# Copyright (C) 2018-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ -f /etc/apk/repositories || ${RBOX_GNU_ALLOW_HOST:-0} == 1 ]] || {
    echo "echo-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
if [[ -f /etc/apk/repositories ]]; then
    default_rbox=/src/target/release/rbox
else
    default_rbox=$repo_root/target/release/rbox
fi
rbox=${RBOX_GNU_RBOX:-$default_rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/echo.sh && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-echo-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/echo"
ln -s "$rbox" "$work/build/src/echo"
cd "$work/run"
AWK=awk _RBOX_TEST_NATIVE_COREUTILS=echo \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
built_programs=echo srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
timeout 30s /bin/bash "$source_root/tests/misc/echo.sh" --no-reexec 9>&2

echo "GNU echo original: complete misc/echo.sh passed"
