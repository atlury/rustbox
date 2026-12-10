#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original misc/sync.sh regression.
# Copyright (C) 2015-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
config_header=${RBOX_GNU_CONFIG_HEADER:-$build_root/lib/config.h}
[[ -f $config_header ]] || config_header=/host/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
[[ -x $rbox && -f $source_root/tests/misc/sync.sh && -f $config_header ]] || exit 2
work=$(mktemp -d /tmp/rbox-sync-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/sync"
ln -s "$rbox" "$work/build/src/sync"
cd "$work/run"
AWK=awk _RBOX_TEST_NATIVE_COREUTILS=sync \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
built_programs=sync srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none SHELL=/bin/bash \
RUN_VERY_EXPENSIVE_TESTS=no \
timeout 60s /bin/bash "$source_root/tests/misc/sync.sh" --no-reexec 9>&2

echo "GNU sync original: 1 pass, 0 prerequisite skip, 0 fail"
