#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original pwd regression set.
# Copyright (C) 2006-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "pwd-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/pwd/argument.sh && -f $build_root/lib/config.h ]] || exit 2
command -v perl >/dev/null || { echo "pwd-original: perl is required" >&2; exit 2; }
command -v strace >/dev/null || { echo "pwd-original: strace is required" >&2; exit 2; }
work=$(mktemp -d /tmp/rbox-pwd-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
cp "$rbox" "$work/bin/pwd"
cp "$rbox" "$work/build/src/pwd"
chmod 755 "$work/bin/pwd" "$work/build/src/pwd"

for test_name in argument pwd-option pwd-long; do
    mkdir "$work/$test_name"
    cd "$work/$test_name"
    status=0
    set +e
    AWK=awk _RBOX_TEST_NATIVE_COREUTILS=pwd PERL5LIB="$source_root/tests" \
    PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
    built_programs=pwd srcdir="$source_root" top_srcdir="$source_root" \
    abs_srcdir="$source_root" abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
    RUN_VERY_EXPENSIVE_TESTS=no \
    timeout 120s /bin/bash "$source_root/tests/pwd/$test_name.sh" --no-reexec 9>&2 \
        >"$work/$test_name.log" 2>&1
    status=$?
    set -e
    if [[ $status == 0 ]]; then
        echo "GNU pwd original $test_name: pass"
    elif [[ $status == 77 ]]; then
        echo "GNU pwd original $test_name: prerequisite skip"
    else
        echo "GNU pwd original $test_name: fail"
        sed -n '1,280p' "$work/$test_name.log"
        exit "$status"
    fi
done
