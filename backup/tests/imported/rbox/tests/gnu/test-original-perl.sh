#!/bin/sh
# Run GNU Coreutils 9.11's original test Perl corpora with host Perl.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
if [ ! -f "$config_header" ]; then
    config_header=/opt/build/coreutils-9.11-single/lib/config.h
fi
[ -x "$rbox" ] && [ -d "$source_root/tests/test" ] \
    && [ -f "$config_header" ] && command -v perl >/dev/null 2>&1 \
    || exit 2

work=$(mktemp -d /tmp/rbox-test-original-perl.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/test"
ln -s "$rbox" "$work/build/src/test"

pass=0 fail=0
for name in test.pl test-diag.pl; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && env _RBOX_TEST_NATIVE_COREUTILS=test LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='test cat chmod cmp cp env expr ln mkdir printf rm sort stat tail touch' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        AWK=awk PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/bash \
        timeout 240s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
            -M"CuTmpdir qw($name)" "$source_root/tests/test/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL original tests/test/$name"
        sed -n '1,720p' "$work/$name.log"
    fi
done
echo "GNU test original Perl: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
