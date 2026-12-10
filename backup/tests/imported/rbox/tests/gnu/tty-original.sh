#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original tty/tty.sh regression.
# Copyright (C) 2017-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[[ -f $config_header ]] || config_header=/opt/build/coreutils-9.11-single/lib/config.h
[[ -x $rbox && -f $source_root/tests/tty/tty.sh && -f $config_header ]] || exit 2

work=$(mktemp -d /tmp/rbox-tty-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/tty"
cd "$work/run"
AWK=awk _RBOX_TEST_NATIVE_COREUTILS=tty \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=tty srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none CC=false CFLAGS= LDFLAGS= SHELL=/bin/bash \
timeout 30s /bin/bash "$source_root/tests/tty/tty.sh" --no-reexec 9>&2

echo "GNU tty original: 1 pass, 0 prerequisite skip, 0 fail"
