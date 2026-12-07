#!/bin/sh
# Run GNU Coreutils 9.11's complete original tsort.pl suite against Rbox.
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
[ -x "$rbox" ] && [ -f "$source_root/tests/misc/tsort.pl" ] \
    && [ -f "$config_header" ] || exit 2
if ! command -v perl >/dev/null 2>&1; then
    echo "GNU tsort original: 0 pass, 10 Perl prerequisite skip, 0 fail (run tsort-original-perl.sh on the host)"
    exit 0
fi

work=$(mktemp -d /tmp/rbox-tsort-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin" "$work/run"
ln -s "$rbox" "$work/bin/tsort"
cd "$work/run"
env _RBOX_TEST_NATIVE_COREUTILS=tsort LC_ALL=C TZ=UTC0 \
    PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs=tsort srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work" \
    CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none PERL=perl \
    CC=false CFLAGS= LDFLAGS= SHELL=/bin/sh \
    perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw(tsort.pl)" "$source_root/tests/misc/tsort.pl"
echo "GNU tsort original: 10 pass, 0 prerequisite skip, 0 fail"
