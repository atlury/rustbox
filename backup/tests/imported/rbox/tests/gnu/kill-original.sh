#!/bin/sh
# Run GNU Coreutils 9.11's complete original tests/misc/kill.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "kill-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/misc/kill.sh" ] || exit 2

work=$(mktemp -d /tmp/rbox-kill-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src" "$work/run"
ln -s "$rbox" "$work/src/kill"
cd "$work/run"

status=0
_RBOX_TEST_NATIVE_COREUTILS=kill \
PATH="$work/src:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
built_programs='kill seq' \
srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
SHELL=/bin/bash /bin/bash "$source_root/tests/misc/kill.sh" --no-reexec \
    </dev/null >"$work/stdout" 2>"$work/stderr" || status=$?
if [ "$status" -ne 0 ]; then
    cat "$work/stdout"
    cat "$work/stderr" >&2
    exit "$status"
fi
echo "GNU kill original: pass"
