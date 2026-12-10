#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/misc/pathchk.sh.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "pathchk-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/pathchk.sh ]] || exit 2
dropper=${RBOX_GNU_RUN_AS_UID:-}
if [[ $(id -u) -eq 0 ]]; then
    [[ -x $dropper ]] || { echo "pathchk-original: provide static RBOX_GNU_RUN_AS_UID" >&2; exit 2; }
    prefix=("$dropper" 65534)
else
    prefix=()
fi
root=$(mktemp -d /tmp/rbox-pathchk-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
chmod 777 "$root"
mkdir "$root/bin" "$root/run"
cp "$rbox" "$root/bin/pathchk"
chmod 755 "$root/bin/pathchk"
chmod 777 "$root/run"
status=0
set +e
"${prefix[@]}" env \
    _RBOX_TEST_NATIVE_COREUTILS=pathchk LC_ALL=C TZ=UTC0 \
    PATH="$root/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
    built_programs=pathchk srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
    /bin/bash -c "cd '$root/run' && /bin/bash '$source_root/tests/misc/pathchk.sh'" \
    >"$root/test.log" 2>&1
status=$?
set -e
case $status in
    0) echo "GNU pathchk original: 1 pass, 0 prerequisite skip, 0 fail" ;;
    77) echo "GNU pathchk original: tests/misc/pathchk.sh prerequisite skip"; sed -n '1,160p' "$root/test.log" ;;
    *) echo "GNU pathchk original: 0 pass, 0 prerequisite skip, 1 fail"; sed -n '1,280p' "$root/test.log" ;;
esac
exit "$status"
