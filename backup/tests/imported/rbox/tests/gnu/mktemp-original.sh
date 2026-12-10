#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original mktemp corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

if [[ -f /etc/apk/repositories ]]; then
    echo "mktemp-original: the complete Perl corpus requires the host test environment" >&2
    exit 2
fi

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/mktemp/mktemp.pl ]] || exit 2
command -v perl >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-mktemp-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/mktemp"

common_path="$work/bin:$source_root/src:$build_root/src:/usr/bin:/bin:/tools"
pass=0 skip=0 fail=0

mkdir "$work/mktemp-pl"
set +e
(
    cd "$work/mktemp-pl"
    PATH="$common_path" built_programs='mktemp printf' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
    PERL=perl SHELL=/bin/sh \
    perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw(mktemp.pl)" "$source_root/tests/mktemp/mktemp.pl"
) >"$work/mktemp-pl.log" 2>&1
status=$?
set -e
case $status in
    0) pass=$((pass + 1)) ;;
    77) echo "GNU mktemp original: mktemp.pl prerequisite skip"; skip=$((skip + 1)) ;;
    *) echo "GNU mktemp original: mktemp.pl failed (status=$status)" >&2
       sed -n '1,300p' "$work/mktemp-pl.log"; fail=$((fail + 1)) ;;
esac

for name in bad-unicode write-error mktemp-misc; do
    mkdir "$work/$name"
    set +e
    (
        cd "$work/$name"
        PATH="$common_path" built_programs='mktemp printf' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
        CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
        SHELL=/bin/sh /bin/sh "$source_root/tests/mktemp/$name.sh" --no-reexec
    ) >"$work/$name.log" 2>&1
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) echo "GNU mktemp original: $name prerequisite skip"; skip=$((skip + 1)) ;;
        *) echo "GNU mktemp original: $name failed (status=$status)" >&2
           sed -n '1,300p' "$work/$name.log"; fail=$((fail + 1)) ;;
    esac
done

echo "GNU mktemp original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
