#!/bin/sh
# Run the complete original GNU Coreutils 9.11 basename.pl against Rbox.
# Copyright (C) 2006-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

if [ ! -f /etc/apk/repositories ] && [ "${RBOX_GNU_ALLOW_HOST:-0}" != 1 ]; then
    echo "basename-original: chroot required (or explicitly set RBOX_GNU_ALLOW_HOST=1 for this stateless test)" >&2
    exit 2
fi

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/misc/basename.pl" ] || exit 2
[ -f "$config_header" ] || exit 2
command -v perl >/dev/null 2>&1 || {
    echo "basename-original: Perl is required in the disposable test chroot" >&2
    exit 2
}

work=$(mktemp -d /tmp/rbox-basename-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/basename"
cd "$work/run"

PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=basename \
srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none \
PERL=perl SHELL=/bin/sh \
perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(basename.pl)" "$source_root/tests/misc/basename.pl"

echo "GNU basename original: complete basename.pl passed"
