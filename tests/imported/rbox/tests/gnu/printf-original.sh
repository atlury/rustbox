#!/bin/sh
# Run GNU Coreutils 9.11's complete original printf regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || { echo "printf-original: refusing to run outside the apk.static chroot" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=/opt/src/coreutils-9.11
[ -x "$rbox" ] && [ -d "$source_root/tests/printf" ] || exit 2
work=$(mktemp -d /tmp/rbox-printf-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/printf"
ln -s "$rbox" "$work/build/src/printf"
for dependency in cat cmp cut env expr head od paste sed seq sort tail timeout tr wc; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=printf LC_ALL=C TZ=UTC0 LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$source_root/src:/tmp/stat-perl:/opt/gnu/coreutils-9.11/bin:/host/usr/bin:/host/bin:/usr/bin:/bin" \
        built_programs='printf cat cmp cut env expr head od paste sed seq sort tail timeout tr wc' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$source_root/config.h" AWK=awk PERL=perl SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
name=printf-cov
mkdir "$work/$name"; status=0
(cd "$work/$name" && common_env timeout 240s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(printf-cov.pl)" "$source_root/tests/printf/printf-cov.pl") >"$work/$name.log" 2>&1 || status=$?
case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1));; *) fail=$((fail+1)); echo "FAIL original tests/printf/printf-cov.pl"; sed -n '1,720p' "$work/$name.log";; esac
for name in printf-hex printf-indexed printf-mb printf-quote printf-surprise printf; do
    mkdir "$work/$name"; status=0
    (cd "$work/$name" && common_env timeout 240s /bin/bash "$source_root/tests/printf/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1));; *) fail=$((fail+1)); echo "FAIL original tests/printf/$name.sh"; sed -n '1,720p' "$work/$name.log";; esac
done
echo "GNU printf original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
