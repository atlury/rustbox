#!/bin/sh
# Run GNU Coreutils 9.11's complete original wc regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "wc-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] && [ -d "$source_root/tests/wc" ] \
    && [ -f "$build_root/lib/config.h" ] || exit 2

work=$(mktemp -d /tmp/rbox-wc-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/wc"
ln -s "$rbox" "$work/build/src/wc"
for dependency in cat env head printf seq shuf timeout touch tr truncate uname; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
for dependency in cmp find grep locale sed xargs; do
    ln -s "$rbox" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=wc LC_ALL=C TZ=UTC0 \
        LOCALE_FR=none LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='wc cat cmp env find grep head locale printf sed seq shuf timeout touch tr truncate uname xargs' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
if command -v perl >/dev/null 2>&1; then
    for name in wc.pl wc-files0-from.pl; do
        mkdir -p "$work/$name/src"
        ln -s "$rbox" "$work/$name/src/wc"
        status=0
        (cd "$work/$name" && common_env timeout 240s perl -w \
            -I"$source_root/tests" -MCuSkip -MCoreutils \
            -M"CuTmpdir qw($name)" "$source_root/tests/wc/$name") \
            >"$work/$name.log" 2>&1 || status=$?
        case $status in
            0) pass=$((pass + 1)) ;;
            77) skip=$((skip + 1)) ;;
            *) fail=$((fail + 1)); echo "FAIL original tests/wc/$name"
               sed -n '1,720p' "$work/$name.log" ;;
        esac
    done
else
    skip=$((skip + 2))
    echo "SKIP original tests/wc/{wc.pl,wc-files0-from.pl}: Perl unavailable (run wc-original-perl.sh on the host)"
fi

for name in wc-cpu wc-files0 wc-nbsp wc-parallel wc-proc wc-total; do
    mkdir -p "$work/$name/src"
    ln -s "$rbox" "$work/$name/src/wc"
    status=0
    (cd "$work/$name" && common_env timeout 240s /bin/bash \
        "$source_root/tests/wc/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/wc/$name.sh"
           sed -n '1,720p' "$work/$name.log" ;;
    esac
done

echo "GNU wc original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
