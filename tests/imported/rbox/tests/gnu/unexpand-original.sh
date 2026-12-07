#!/bin/sh
# Run GNU Coreutils 9.11's complete original unexpand regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ -c /dev/zero ] || {
    echo "unexpand-original: /dev/zero must be a character device" >&2
    exit 2
}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[ -f "$config_header" ] || config_header=/opt/build/coreutils-9.11-single/lib/config.h
[ -x "$rbox" ] && [ -d "$source_root/tests/unexpand" ] \
    && [ -f "$config_header" ] || exit 2

work=$(mktemp -d /tmp/rbox-unexpand-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/unexpand"
ln -s "$rbox" "$work/build/src/unexpand"
for dependency in cat cmp env printf timeout; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
ln -s "$build_root/src/getlimits" "$work/bin/getlimits"
ln -s "$repo_root/tests/gnu/getconf-pagesize.sh" "$work/bin/getconf"
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=unexpand LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='unexpand cat cmp env printf timeout' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        LOCALE_FR_UTF8="${test_locale:-none}" AWK=awk PERL=perl \
        CC=false CFLAGS= LDFLAGS= SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0

name=unexpand.pl
if command -v perl >/dev/null 2>&1; then
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env perl -w -I"$source_root/tests" \
        -MCuSkip -MCoreutils -M"CuTmpdir qw($name)" \
        "$source_root/tests/unexpand/$name") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1));;
        *) fail=$((fail + 1)); echo "FAIL original tests/unexpand/$name"; sed -n '1,720p' "$work/$name.log";;
    esac
else
    skip=$((skip + 1))
    echo "SKIP original tests/unexpand/$name: Perl unavailable (run unexpand-original-perl.sh on the host)"
fi

for name in mb.sh bounded-memory.sh; do
    mkdir "$work/$name"
    mkdir "$work/$name/src"
    ln -s "$rbox" "$work/$name/src/unexpand"
    status=0
    test_locale=none
    # The isolated chroot intentionally has no glibc locale archive.  The
    # complete UTF-8 group is run by unexpand-original-mb.sh on the host.
    [ "$name" = mb.sh ] && test_locale=none
    (cd "$work/$name" && test_locale="$test_locale" \
        common_env /bin/bash "$source_root/tests/unexpand/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1));;
        *) fail=$((fail + 1)); echo "FAIL original tests/unexpand/$name"; sed -n '1,720p' "$work/$name.log";;
    esac
done
echo "GNU unexpand original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
