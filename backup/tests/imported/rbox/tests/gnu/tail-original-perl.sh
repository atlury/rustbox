#!/bin/sh
# Run GNU Coreutils 9.11's original tests/tail/tail.pl with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "tail-original-perl: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
if [ ! -f "$config_header" ]; then
    config_header=/opt/build/coreutils-9.11-single/lib/config.h
fi
[ -x "$rbox" ] && [ -f "$source_root/tests/tail/tail.pl" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-tail-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/tail"
ln -s "$rbox" "$work/build/src/tail"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=tail LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
    built_programs='tail basename cat chmod cp cut date dd dirname env expr grep head kill ln ls mkdir mkfifo mv printf pwd readlink rm rmdir sed seq sleep sort stat sync tac tee test timeout touch tr truncate wc yes' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" AWK=awk PERL=perl \
    CONFIG_SHELL=/bin/bash SHELL=/bin/bash RUN_EXPENSIVE_TESTS=yes \
    timeout 180s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(tail.pl)' "$source_root/tests/tail/tail.pl")

echo "GNU tail original Perl: 1 pass, 0 fail"
