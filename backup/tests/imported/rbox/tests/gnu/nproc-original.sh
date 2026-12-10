#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original nproc regression directory.
# Copyright (C) 2009-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "nproc-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/nproc/nproc-avail.sh && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-nproc-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/nproc"
ln -s "$rbox" "$work/build/src/nproc"
pass=0 skip=0 fail=0
# nproc-quota-systemd is intentionally outside Rbox's systemd-free scope.
for name in nproc-avail nproc-override nproc-positive nproc-quota; do
    mkdir "$work/$name"; cd "$work/$name"
    set +e
    AWK=awk _RBOX_TEST_NATIVE_COREUTILS=nproc \
    PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    built_programs=nproc srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
    timeout 90s /bin/bash "$source_root/tests/nproc/$name.sh" --no-reexec 9>&2 \
        >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *)
            fail=$((fail + 1)); echo "GNU nproc original: $name failed (status=$status)" >&2
            sed -n '1,220p' stdout; sed -n '1,220p' stderr >&2
            ;;
    esac
done
echo "GNU nproc original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
