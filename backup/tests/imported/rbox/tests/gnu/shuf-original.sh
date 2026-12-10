#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original shuf regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/shuf && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-shuf-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=shuf LC_ALL=C TZ=UTC0 RUN_EXPENSIVE_TESTS=yes \
        PATH="$1/src:$build_root/src:$prefix/bin:/usr/bin:/bin" \
        built_programs='shuf cat chmod cmp env fmt grep head paste printf seq sort timeout touch wc' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$build_root" CONFIG_HEADER="$build_root/lib/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash "${@:2}"
}
pass=0 skip=0 fail=0
for name in shuf shuf-reservoir; do
    mkdir -p "$work/$name/src"
    cp "$rbox" "$work/$name/src/shuf"
    status=0
    (cd "$work/$name" && common_env "$work/$name" timeout 300s \
        /bin/bash "$source_root/tests/shuf/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass+1));;
        77) skip=$((skip+1)); echo "SKIP original tests/shuf/$name.sh"; sed -n '1,120p' "$work/$name.log";;
        *) fail=$((fail+1)); echo "FAIL original tests/shuf/$name.sh"; sed -n '1,720p' "$work/$name.log";;
    esac
done
echo "GNU shuf original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
