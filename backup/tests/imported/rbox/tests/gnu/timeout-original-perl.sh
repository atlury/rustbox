#!/bin/sh
# Run GNU Coreutils 9.11's original timeout-blocked.pl with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "timeout-original-perl: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/aarch64-unknown-linux-musl/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/root/bootstrap/sources/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/root/bootstrap/sources/coreutils-9.11-build}
config_header=$build_root/lib/config.h
if [ ! -f "$config_header" ]; then
    config_header=/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
fi
[ -x "$rbox" ] && [ -f "$source_root/tests/timeout/timeout-blocked.pl" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-timeout-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/timeout"
ln -s "$rbox" "$work/build/src/timeout"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=timeout LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
    built_programs='timeout cat chmod cp date env expr grep mkdir printf rm sed sleep sort tail touch true' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" AWK=awk PERL=perl \
    CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
    timeout 300s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(timeout-blocked.pl)' \
        "$source_root/tests/timeout/timeout-blocked.pl")

echo "GNU timeout original Perl: 1 pass, 0 fail"
