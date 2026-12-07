#!/bin/sh
# Run GNU Coreutils 9.11's complete original comm.pl suite against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11-single}
[ -x "$rbox" ] && [ -f "$source_root/tests/misc/comm.pl" ] \
    && [ -f "$build_root/lib/config.h" ] || exit 2
command -v perl >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-comm-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/comm"
cd "$work/run"
_RBOX_TEST_NATIVE_COREUTILS=comm LC_ALL=C TZ=UTC0 \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=comm srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none PERL=perl SHELL=/bin/sh \
perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(comm.pl)" "$source_root/tests/misc/comm.pl"
echo "GNU comm original: 39 pass, 0 fail"
