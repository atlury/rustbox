#!/bin/sh
# Run GNU Coreutils 9.11's complete original tests/misc/nohup.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ "${RBOX_GNU_ALLOW_HOST:-0}" = 1 ] || [ -f /etc/apk/repositories ] || {
    echo "nohup-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/misc/nohup.sh" ] || exit 2

work=$(mktemp -d /tmp/rbox-nohup-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src" "$work/run"
ln -s "$rbox" "$work/src/nohup"
cd "$work/run"

status=0
_RBOX_TEST_NATIVE_COREUTILS=nohup \
PATH="$work/src:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
built_programs=nohup \
srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
SHELL=/bin/sh /bin/sh "$source_root/tests/misc/nohup.sh" \
    </dev/null >"$work/stdout" 2>"$work/stderr" || status=$?
cat "$work/stdout"
cat "$work/stderr" >&2
case $status in
    0) echo "GNU nohup original: 1 pass, 0 prerequisite skip, 0 fail" ;;
    77) echo "GNU nohup original: tests/misc/nohup.sh prerequisite skip" >&2 ;;
    *) echo "GNU nohup original: 0 pass, 0 prerequisite skip, 1 fail" >&2 ;;
esac
exit "$status"
