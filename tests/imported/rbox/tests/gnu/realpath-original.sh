#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/misc/realpath.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "realpath-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] || exit 2
[ -f "$source_root/tests/misc/realpath.sh" ] || exit 2

work=$(mktemp -d /tmp/rbox-realpath-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src" "$work/run"
cp "$rbox" "$work/src/realpath"
chmod 755 "$work/src/realpath"
cd "$work/run"

status=0
_RBOX_TEST_NATIVE_COREUTILS=realpath \
PATH="$work/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
built_programs='realpath stat' \
srcdir="$source_root" top_srcdir="$source_root" \
abs_srcdir="$source_root" abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
SHELL=/bin/bash /bin/bash "$source_root/tests/misc/realpath.sh" \
    </dev/null >"$work/stdout" 2>"$work/stderr" || status=$?
if [ "$status" -ne 0 ]; then
    cat "$work/stdout"
    cat "$work/stderr" >&2
    exit "$status"
fi
echo "GNU realpath original: pass"
