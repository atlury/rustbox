#!/bin/sh
# Run the complete original GNU Coreutils 9.11 numfmt.pl suite against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ "${RBOX_GNU_ALLOW_HOST:-0}" = 1 ] || [ -f /etc/apk/repositories ] || {
    echo "numfmt-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
perl=${RBOX_GNU_PERL:-perl}
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/numfmt/numfmt.pl" ] || exit 2
command -v "$perl" >/dev/null 2>&1 || {
    echo "numfmt-original: install perl in the disposable chroot with apk.static" >&2
    exit 2
}

work=$(mktemp -d /tmp/rbox-numfmt-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/numfmt"
cd "$work/run"

PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
built_programs=numfmt \
srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
PERL="$perl" SHELL=/bin/sh \
"$perl" -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(numfmt.pl)" "$source_root/tests/numfmt/numfmt.pl"
