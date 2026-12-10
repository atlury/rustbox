#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original tee regression directory.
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
[[ -x $rbox && -f $source_root/tests/tee/tee.sh && -f $config_header ]] || exit 2
work=$(mktemp -d /tmp/rbox-tee-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/tee"
ln -s "$rbox" "$work/build/src/tee"
for dependency in cat chmod cp dd env expr grep head printf rm seq sleep \
    test timeout; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
pass=0 skip=0 fail=0
for name in append tee; do
    mkdir "$work/$name"
    cd "$work/$name"
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=tee \
    PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/opt/host-tools:/tools:/tools/bin:/usr/bin:/bin" \
    built_programs='tee seq' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" AWK=awk LOCALE_FR_UTF8=none SHELL=/bin/sh \
    timeout 180s /bin/sh "$source_root/tests/tee/$name.sh" >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) echo "GNU tee original: $name failed (status=$status)" >&2
           cat stdout; cat stderr >&2; fail=$((fail + 1)) ;;
    esac
done
echo "GNU tee original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
