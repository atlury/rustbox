#!/usr/bin/env bash
# Run the safe original GNU Coreutils 9.11 mkdir regressions against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "mkdir-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/mkdir/perm.sh ]] || exit 2

work=$(mktemp -d /tmp/rbox-mkdir-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
ln -s "$rbox" "$work/src/mkdir"

# writable-under-readonly.sh performs loop mounts. It is intentionally left to
# a private-mount-namespace system suite; every non-mounting original test is
# run here. Platform tests retain their upstream prerequisite-driven skips.
tests=(p-1 p-2 p-3 p-acl p-slashdot p-thru-slink p-v parents perm restorecon
    selinux smack-no-root smack-root special-1 t-slash)
pass=0 skip=0 fail=0
for name in "${tests[@]}"; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=mkdir \
    PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
    built_programs=mkdir \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir=/opt/build/coreutils-9.11 \
    CONFIG_HEADER=/opt/build/coreutils-9.11/lib/config.h LOCALE_FR_UTF8=none \
    SHELL=/bin/sh /bin/sh "$source_root/tests/mkdir/$name.sh" \
        --no-reexec >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77)
            echo "GNU mkdir original: $name platform skip"
            skip=$((skip + 1))
            ;;
        *)
            echo "GNU mkdir original: $name failed (status=$status)" >&2
            cat stdout
            cat stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done

echo "GNU mkdir original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
