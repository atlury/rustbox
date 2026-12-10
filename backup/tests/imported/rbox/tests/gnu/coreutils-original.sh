#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original misc/coreutils.sh regression.
# Copyright (C) 2014-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
in_chroot=0
[[ -f /etc/apk/repositories ]] && in_chroot=1
if (( ! in_chroot )) && [[ ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "coreutils-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
fi
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
if (( in_chroot )); then default_rbox=/src/target/release/rbox; else default_rbox=$repo_root/target/release/rbox; fi
rbox=${RBOX_GNU_RBOX:-$default_rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11-single}
[[ -x $rbox && -f $source_root/tests/misc/coreutils.sh && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-coreutils-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/coreutils"
ln -s "$rbox" "$work/build/src/coreutils"
cd "$work/build"
AWK=awk _RBOX_TEST_NATIVE_COREUTILS=coreutils \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
built_programs=coreutils srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
RUN_VERY_EXPENSIVE_TESTS=no \
timeout 60s /bin/bash "$source_root/tests/misc/coreutils.sh" --no-reexec 9>&2
