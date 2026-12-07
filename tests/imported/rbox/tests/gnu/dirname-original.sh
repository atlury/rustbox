#!/bin/sh
# Run the complete original GNU Coreutils 9.11 dirname.pl against Rbox.
# Copyright (C) 2006-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || [ "${RBOX_GNU_ALLOW_HOST:-0}" = 1 ] || {
    echo "dirname-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}

repo_root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
if [ -f /etc/apk/repositories ]; then default_rbox=/src/target/release/rbox; else default_rbox=$repo_root/target/release/rbox; fi
rbox=${RBOX_GNU_RBOX:-$default_rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/misc/dirname.pl" ] || exit 2
command -v perl >/dev/null 2>&1 || {
    echo "dirname-original: Perl is required in the disposable test chroot" >&2
    exit 2
}

work=$(mktemp -d /tmp/rbox-dirname-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/dirname"
cd "$work/run"

PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=dirname \
srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
PERL=perl SHELL=/bin/sh \
perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(dirname.pl)" "$source_root/tests/misc/dirname.pl"
