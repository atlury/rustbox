#!/bin/sh
# Run GNU Coreutils 9.11's unchanged tac regression corpus.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/tac-focused/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=${RBOX_GNU_CONFIG_HEADER:-$build_root/lib/config.h}
[ -x "$rbox" ] && [ -d "$source_root/tests/tac" ] \
    && [ -f "$config_header" ] || exit 2
work=$(mktemp -d /tmp/rbox-tac-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/tac"
ln -s "$rbox" "$work/build/src/tac"
for dependency in cat cmp cp env printf sed seq timeout; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=tac LC_ALL=C TZ=UTC0 LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='tac cat cmp cp env printf sed seq timeout' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        AWK=awk PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
if PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
    command -v perl >/dev/null 2>&1; then
    name=tac
    mkdir "$work/$name"; status=0
    (cd "$work/$name" && common_env timeout 240s perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw(tac.pl)" "$source_root/tests/tac/tac.pl") >"$work/$name.log" 2>&1 || status=$?
    case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1));; *) fail=$((fail+1)); echo "FAIL original tests/tac/tac.pl"; sed -n '1,720p' "$work/$name.log";; esac
else
    skip=$((skip+1))
    echo "GNU tac original: tac.pl prerequisite skip (run tac-original-perl.sh on the host)"
fi
for name in tac-2-nonseekable tac-locale tac-continue; do
    ln -s "$source_root/tests/tac/$name.sh" "$work/$name.sh"
    mkdir "$work/$name"; status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash "../$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in 0) pass=$((pass+1));; 77) skip=$((skip+1)); echo "GNU tac original: $name prerequisite skip"; sed -n '1,220p' "$work/$name.log";; *) fail=$((fail+1)); echo "FAIL original tests/tac/$name.sh"; sed -n '1,720p' "$work/$name.log";; esac
done
echo "GNU tac original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
