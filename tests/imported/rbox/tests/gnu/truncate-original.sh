#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original truncate regression directory.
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
[[ -x $rbox && -f $source_root/tests/truncate/truncate-parameters.sh && -f $config_header ]] || exit 2

work=$(mktemp -d /tmp/rbox-truncate-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
cp "$rbox" "$work/src/truncate"
chmod 755 "$work" "$work/src" "$work/src/truncate"

tests=(multiple-files truncate-dangling-symlink truncate-dir-fail
    truncate-fail-diag truncate-fifo truncate-no-create-missing
    truncate-overflow truncate-parameters truncate-relative)
pass=0
skip=0
fail=0
# The owned-by-other test requires Coreutils' configured non-root account.
# This minimal apk.static image deliberately has no such account.
if id nobody >/dev/null 2>&1; then
    tests+=(truncate-owned-by-other)
else
    skip=$((skip + 1))
fi
for name in "${tests[@]}"; do
    mkdir "$work/$name"
    cd "$work/$name"
    runner=(/bin/sh)
    if [[ $name == truncate-fail-diag ]]; then
        chown 65534:65534 "$work/$name"
        runner=(setpriv --reuid=65534 --regid=65534 --clear-groups /bin/sh)
    fi
    set +e
    _RBOX_TEST_NATIVE_COREUTILS=truncate \
    PATH="$work/src:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs='truncate stat' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$config_header" LOCALE_FR_UTF8=none CC=false CFLAGS= LDFLAGS= \
    SHELL=/bin/sh "${runner[@]}" "$source_root/tests/truncate/$name.sh" \
        >stdout 2>stderr
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77)
            skip=$((skip + 1))
            echo "GNU truncate original: $name platform skip"
            ;;
        *)
            echo "GNU truncate original: $name failed (status=$status)" >&2
            cat stdout
            cat stderr >&2
            fail=$((fail + 1))
            ;;
    esac
done

echo "GNU truncate original: $pass pass, $skip platform skip, $fail fail"
((fail == 0))
