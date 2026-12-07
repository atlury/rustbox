#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original tests/ln suite against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "ln-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/ln && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-ln-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/ln"

tests=(backup-1 backup-suffix-traversal hard-backup hard-to-sym misc
    non-utf8-src relative sf-1 slash-decorated-nonexistent-dest target-1)
pass=0 skip=0 fail=0
for name in "${tests[@]}"; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=ln \
    PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
    built_programs='cat chmod cmp cp cut env expr grep head ln ls mkdir mv printf pwd readlink rm sed sort stat tail test timeout touch tr wc ginstall' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=C.UTF-8 \
    AWK=awk PERL=perl \
    SHELL=/bin/bash /bin/bash "$source_root/tests/ln/$name.sh" --no-reexec \
        >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0)
            echo "GNU ln original: $name pass"
            pass=$((pass + 1))
            ;;
        77)
            echo "GNU ln original: $name platform skip"
            skip=$((skip + 1))
            ;;
        *)
            echo "GNU ln original: $name failed (status=$status)" >&2
            cat stdout
            cat stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done

echo "GNU ln original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
