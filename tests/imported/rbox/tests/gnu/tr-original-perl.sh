#!/bin/sh
# Run GNU Coreutils 9.11's unchanged tests/tr/tr.pl with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ ! -f /etc/apk/repositories ] || {
    echo "tr-original-perl: refusing to expose host Perl inside the bootstrap chroot" >&2
    exit 2
}
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
if [ ! -f "$config_header" ]; then
    config_header=/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
fi
[ -x "$rbox" ] && [ -f "$source_root/tests/tr/tr.pl" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-tr-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/tr"
ln -s "$rbox" "$work/build/src/tr"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=tr LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:/usr/bin:/bin" built_programs=tr \
    srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
    abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" CC=false \
    PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
    timeout 300s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(tr.pl)' "$source_root/tests/tr/tr.pl")

echo "GNU tr original Perl: 1 corpus pass, 0 prerequisite skip, 0 fail"
