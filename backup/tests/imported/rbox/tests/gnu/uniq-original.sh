#!/bin/sh
# Run GNU Coreutils 9.11's complete original uniq regression directory.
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
[ -x "$rbox" ] && [ -d "$source_root/tests/uniq" ] \
    && [ -f "$config_header" ] || exit 2

work=$(mktemp -d /tmp/rbox-uniq-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/uniq"
ln -s "$rbox" "$work/build/src/uniq"
for dependency in cat cmp env printf seq timeout wc; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=uniq LC_ALL=C TZ=UTC0 \
        LOCALE_FR=none LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='uniq cat cmp env printf seq timeout wc' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$config_header" AWK=awk PERL=perl \
        CC=false CFLAGS= LDFLAGS= SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
name=uniq.pl
if command -v perl >/dev/null 2>&1; then
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 180s perl -w \
        -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw($name)" "$source_root/tests/uniq/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/uniq/$name"
           sed -n '1,720p' "$work/$name.log" ;;
    esac
else
    skip=$((skip + 1))
    echo "SKIP original tests/uniq/$name: Perl unavailable"
fi

for name in uniq-perf uniq-collate; do
    mkdir "$work/$name"
    mkdir "$work/$name/src"
    ln -s "$rbox" "$work/$name/src/uniq"
    status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/uniq/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/uniq/$name.sh"
           sed -n '1,720p' "$work/$name.log" ;;
    esac
done

echo "GNU uniq original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
