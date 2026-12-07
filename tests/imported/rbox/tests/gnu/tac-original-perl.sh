#!/bin/sh
# Run GNU Coreutils 9.11's original tests/tac/tac.pl with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "tac-original-perl: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/aarch64-unknown-linux-musl/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/root/bootstrap/sources/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/root/bootstrap/sources/coreutils-9.11-build}
config_header=${RBOX_GNU_CONFIG_HEADER:-$build_root/lib/config.h}
[ -f "$config_header" ] || config_header=/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
[ -x "$rbox" ] && [ -f "$source_root/tests/tac/tac.pl" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-tac-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/tac"
ln -s "$rbox" "$work/build/src/tac"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=tac LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
    built_programs='tac cat cmp cp env printf sed seq timeout' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" AWK=awk PERL=perl \
    CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
    timeout 240s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(tac.pl)' "$source_root/tests/tac/tac.pl")

echo "GNU tac original Perl: 1 pass, 0 fail"
