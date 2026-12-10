#!/bin/sh
# Run GNU Coreutils 9.11's complete original seq regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] && [ -d "$source_root/tests/seq" ] || exit 2
work=$(mktemp -d /tmp/rbox-seq-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
cp "$rbox" "$work/bin/seq"
cp "$rbox" "$work/build/src/seq"
for dependency in cat cmp env head printf sed tail timeout tr wc; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
ln -s "$build_root/src/getlimits" "$work/bin/getlimits"
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=seq LC_ALL=C TZ=UTC0 LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$source_root/src:/tmp/stat-perl:/opt/gnu/coreutils-9.11/bin:/host/usr/bin:/host/bin:/usr/bin:/bin" \
        built_programs='seq cat cmp env head printf sed tail timeout tr wc' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$build_root" CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        CC="${CC:-cc}" SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
name=seq
mkdir "$work/$name"; status=0
(cd "$work/$name" && common_env timeout 300s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(seq.pl)" "$source_root/tests/seq/seq.pl") >"$work/$name.log" 2>&1 || status=$?
case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1)); echo "SKIP original tests/seq/seq.pl"; sed -n '1,120p' "$work/$name.log";; *) fail=$((fail+1)); echo "FAIL original tests/seq/seq.pl"; sed -n '1,720p' "$work/$name.log";; esac
for name in seq-epipe seq-extra-number seq-io-errors seq-locale seq-long-double seq-precision; do
    mkdir -p "$work/$name/src"; cp "$rbox" "$work/$name/src/seq"; status=0
    (cd "$work/$name" && common_env /bin/bash -c \
        'hash -p "$1" seq; . "$2"' sh "$work/$name/src/seq" "$source_root/tests/seq/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1)); echo "SKIP original tests/seq/$name.sh"; sed -n '1,120p' "$work/$name.log";; *) fail=$((fail+1)); echo "FAIL original tests/seq/$name.sh"; sed -n '1,720p' "$work/$name.log";; esac
done
echo "GNU seq original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
