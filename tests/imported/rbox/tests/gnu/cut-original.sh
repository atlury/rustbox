#!/bin/sh
# Run GNU Coreutils 9.11's complete original cut regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "cut-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[ -x "$rbox" ] && [ -f "$source_root/tests/cut/cut.pl" ] || exit 2
command -v perl >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-cut-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/cut"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=cut LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs=cut srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
        CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none \
        PERL=perl SHELL=/bin/sh "$@"
}

pass=0
mkdir "$work/cut-pl"
if (cd "$work/cut-pl" && common_env perl -w \
        -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw(cut.pl)" "$source_root/tests/cut/cut.pl") \
    >"$work/cut-pl.log" 2>&1; then
    pass=$((pass + 1))
else
    echo "FAIL original tests/cut/cut.pl"
    sed -n '1,240p' "$work/cut-pl.log"
    exit 1
fi

skip=0
for name in cut-huge-range bounded-memory mb-non-utf8; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 60s /bin/sh \
        "$source_root/tests/cut/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) echo "FAIL original tests/cut/$name.sh"
           sed -n '1,240p' "$work/$name.log"; exit 1 ;;
    esac
done

echo "GNU cut original: $pass pass, $skip unavailable-locale skip, 0 fail"
