#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original misc/printenv.sh regression.
# Copyright (C) 2009-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "printenv-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/printenv.sh && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-printenv-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
cp "$rbox" "$work/bin/printenv"
chmod 755 "$work/bin/printenv"
cd "$work/run"
status=0
set +e
AWK=awk \
PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
built_programs=printenv srcdir="$source_root" top_srcdir="$source_root" \
abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
timeout 30s /bin/bash "$source_root/tests/misc/printenv.sh" --no-reexec 9>&2 \
    >"$work/test.log" 2>&1
status=$?
set -e
case $status in
    0) echo "GNU printenv original: 1 pass, 0 prerequisite skip, 0 fail" ;;
    77) echo "GNU printenv original: tests/misc/printenv.sh prerequisite skip"; sed -n '1,160p' "$work/test.log" ;;
    *) echo "GNU printenv original: 0 pass, 0 prerequisite skip, 1 fail"; sed -n '1,280p' "$work/test.log" ;;
esac
exit "$status"
