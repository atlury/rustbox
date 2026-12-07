#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original touch regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[[ -f $config_header ]] || config_header=/opt/build/coreutils-9.11-single/lib/config.h
[[ -x $rbox && -d $source_root/tests/touch && -f $config_header ]] || exit 2

work=$(mktemp -d /tmp/rbox-touch-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/touch"
ln -s "$rbox" "$work/build/src/touch"
chmod 755 "$work" "$work/bin" "$work/build" "$work/build/src"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=touch LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/opt/host-tools:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='touch cat chmod chgrp chroot cmp cp date env expr grep ln ls mkdir rm sed sleep stat test timeout uname' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        AWK=awk PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/sh "$@"
}

pass=0 skip=0 fail=0
for test_file in "$source_root"/tests/touch/*.sh; do
    name=${test_file##*/}
    mkdir "$work/$name"
    runner=()
    case $name in
        fail-diag.sh|not-owner.sh|read-only.sh)
            chown 65534:65534 "$work/$name"
            runner=(setpriv --reuid=65534 --regid=65534 --clear-groups)
            ;;
    esac
    status=0
    (cd "$work/$name" && common_env "${runner[@]}" timeout 300s /bin/sh "$test_file") \
        >"$work/$name.stdout" 2>"$work/$name.stderr" || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77)
            skip=$((skip + 1))
            printf 'SKIP original tests/touch/%s\n' "$name"
            ;;
        *)
            fail=$((fail + 1))
            printf 'FAIL original tests/touch/%s status=%d\n' "$name" "$status"
            sed -n '1,720p' "$work/$name.stdout"
            sed -n '1,720p' "$work/$name.stderr"
            ;;
    esac
done

printf 'GNU touch original: %d pass, %d platform skip, %d fail\n' "$pass" "$skip" "$fail"
((fail == 0))
