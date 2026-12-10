#!/bin/sh
# Run GNU Coreutils 9.11's original wc Perl corpora with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "wc-original-perl: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/aarch64-unknown-linux-musl/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/root/bootstrap/sources/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/root/bootstrap/sources/coreutils-9.11-build}
[ -x "$rbox" ] && [ -f "$source_root/tests/wc/wc.pl" ] \
    && [ -f "$source_root/tests/wc/wc-files0-from.pl" ] \
    && [ -f "$build_root/lib/config.h" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-wc-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/wc"
ln -s "$rbox" "$work/build/src/wc"

pass=0 skip=0 fail=0
for name in wc.pl wc-files0-from.pl; do
    mkdir -p "$work/$name/src"
    ln -s "$rbox" "$work/$name/src/wc"
    status=0
    (cd "$work/$name" && env _RBOX_TEST_NATIVE_COREUTILS=wc LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
        built_programs='wc cat cmp env find grep head locale printf sed seq shuf timeout touch tr truncate uname xargs' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR=none \
        LOCALE_FR_UTF8=en_US.UTF-8 AWK=awk PERL=perl \
        CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
        timeout 300s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
            -M"CuTmpdir qw($name)" "$source_root/tests/wc/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/wc/$name"
           sed -n '1,720p' "$work/$name.log" ;;
    esac
done

echo "GNU wc original Perl: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
