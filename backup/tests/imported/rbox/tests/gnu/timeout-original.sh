#!/bin/sh
# Run GNU Coreutils 9.11's complete timeout regression directory in isolation.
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
    config_header=/host/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
fi
[ -x "$rbox" ] && [ -d "$source_root/tests/timeout" ] \
    && [ -f "$config_header" ] || exit 2
work=$(mktemp -d /tmp/rbox-timeout-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/timeout"
ln -s "$rbox" "$work/build/src/timeout"
for dependency in cat chmod cp date env expr grep mkdir printf rm sleep sort tail touch true; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=timeout LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/opt/host-tools:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='timeout cat chmod cp date env expr grep mkdir printf rm sed sleep sort tail touch true' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        AWK=awk PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
for name in timeout-parameters.sh timeout-large-parameters.sh timeout.sh timeout-group.sh init-parent.sh; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 300s /bin/bash "$source_root/tests/timeout/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1));;
        *) fail=$((fail + 1)); echo "FAIL original tests/timeout/$name"; sed -n '1,720p' "$work/$name.log";;
    esac
done
if PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
    command -v perl >/dev/null 2>&1; then
    name=timeout-blocked.pl
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 300s perl -w -I"$source_root/tests" \
        -MCuSkip -MCoreutils -M"CuTmpdir qw($name)" "$source_root/tests/timeout/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1));;
        *) fail=$((fail + 1)); echo "FAIL original tests/timeout/$name"; sed -n '1,720p' "$work/$name.log";;
    esac
else
    skip=$((skip + 1))
    echo "GNU timeout original: timeout-blocked.pl prerequisite skip (run timeout-original-perl.sh on the host)"
fi
echo "GNU timeout original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
