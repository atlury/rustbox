#!/usr/bin/env bash
# Run GNU Coreutils 9.11's original mknod/mkfifo restrictive-umask regression.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "mknod-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/mknod.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-mknod-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/mknod"

set +e
(
    cd "$work/run"
    _RBOX_TEST_NATIVE_COREUTILS=mknod \
    PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
    built_programs='mknod mkfifo mkdir ls cut' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir=/opt/build/coreutils-9.11 \
    CONFIG_HEADER=/opt/build/coreutils-9.11/lib/config.h LOCALE_FR_UTF8=none \
    SHELL=/bin/sh /bin/sh "$source_root/tests/misc/mknod.sh" --no-reexec
) >"$work/stdout" 2>"$work/stderr"
status=$?
set -e

case $status in
    0)
        echo "GNU mknod original: 1 pass, 0 prerequisite skip, 0 fail"
        ;;
    77)
        echo "GNU mknod original: mknod.sh device/FIFO prerequisite skip"
        echo "GNU mknod original: 0 pass, 1 prerequisite skip, 0 fail"
        ;;
    *)
        echo "GNU mknod original: mknod.sh failed (status=$status)" >&2
        cat "$work/stdout"
        cat "$work/stderr" >&2
        echo "GNU mknod original: 0 pass, 0 prerequisite skip, 1 fail"
        exit 1
        ;;
esac
