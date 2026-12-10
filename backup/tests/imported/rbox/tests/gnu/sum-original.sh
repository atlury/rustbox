#!/bin/sh
# Run GNU Coreutils 9.11's unchanged sum.pl and sum-sysv.sh regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "sum-original: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/sum-focused/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/root/bootstrap/sources/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/root/bootstrap/sources/coreutils-9.11-single-build}
[ -x "$rbox" ] && [ -f "$source_root/tests/cksum/sum.pl" ] \
    && [ -f "$source_root/tests/cksum/sum-sysv.sh" ] \
    && [ -f "$build_root/lib/config.h" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-sum-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/perl" "$work/sysv"
ln -s "$rbox" "$work/bin/sum"
ln -s "$rbox" "$work/build/src/sum"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=sum LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
        built_programs='sum cat cmp env printf timeout' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        CONFIG_SHELL=/bin/bash SHELL=/bin/bash "$@"
}

(cd "$work/perl" && common_env timeout 300s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M'CuTmpdir qw(sum.pl)' "$source_root/tests/cksum/sum.pl")
(cd "$work/sysv" && common_env timeout 300s /bin/bash \
    "$source_root/tests/cksum/sum-sysv.sh")

echo "GNU sum original: 2 pass, 0 prerequisite skip, 0 fail"
