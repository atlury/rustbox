#!/bin/sh
# Run GNU Coreutils 9.11's original tests/unexpand/unexpand.pl with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[ -f "$config_header" ] || config_header=/opt/build/coreutils-9.11-single/lib/config.h
[ -x "$rbox" ] && [ -f "$source_root/tests/unexpand/unexpand.pl" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-unexpand-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src" "$work/run"
ln -s "$rbox" "$work/bin/unexpand"
ln -s "$rbox" "$work/build/src/unexpand"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=unexpand LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:/usr/bin:/bin" \
    built_programs='unexpand cat cmp env printf timeout' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none AWK=awk \
    PERL=perl CC=false CFLAGS= LDFLAGS= CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
    timeout 300s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(unexpand.pl)' "$source_root/tests/unexpand/unexpand.pl")

echo "GNU unexpand original Perl: 1 pass, 0 prerequisite skip, 0 fail"
