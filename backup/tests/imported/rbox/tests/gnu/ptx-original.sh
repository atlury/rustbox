#!/bin/bash
# Run GNU Coreutils 9.11's complete original ptx regression directory against
# the native Rbox implementation.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

[[ -f /etc/apk/repositories ]] || { echo "ptx-original: refusing to run outside the apk.static chroot" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/ptx ]] || exit 2
work=$(mktemp -d /tmp/rbox-ptx-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/ptx"
for dependency in cat cmp env printf sed sort timeout touch uniq; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=ptx LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='ptx cat cmp env printf sed sort timeout touch uniq' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$source_root/lib/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
mkdir "$work/ptx.pl"
status=0
(cd "$work/ptx.pl" && common_env timeout 240s perl -w -I"$source_root/tests" \
    -MCuSkip -MCoreutils -M"CuTmpdir qw(ptx.pl)" \
    "$source_root/tests/ptx/ptx.pl") >"$work/ptx.pl.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1));;
    77) skip=$((skip + 1));;
    *) fail=$((fail + 1)); echo 'FAIL original tests/ptx/ptx.pl'; sed -n '1,720p' "$work/ptx.pl.log";;
esac

mkdir "$work/ptx-overrun"
status=0
(cd "$work/ptx-overrun" && common_env timeout 240s /bin/bash \
    "$source_root/tests/ptx/ptx-overrun.sh") >"$work/ptx-overrun.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1));;
    77) skip=$((skip + 1));;
    *) fail=$((fail + 1)); echo 'FAIL original tests/ptx/ptx-overrun.sh'; sed -n '1,720p' "$work/ptx-overrun.log";;
esac

echo "GNU ptx original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
