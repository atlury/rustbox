#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete sort regression directory against Rbox.
# Copyright (C) 2008-2026 Free Software Foundation, Inc.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -x $build_root/src/getlimits ]] || exit 2
root=$(mktemp -d /tmp/rbox-sort-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/bin" "$root/build/src"
native_sort=$root/bin/sort
cp "$rbox" "$native_sort"
ln -s "$native_sort" "$root/build/src/sort"
ln -s "$build_root/src/getlimits" "$root/build/src/getlimits"
ln -s "$gnu_prefix/bin/test" "$root/build/src/test"
ln -s "$gnu_prefix/bin/printf" "$root/build/src/printf"
ln -s "$gnu_prefix/bin/ls" "$root/build/src/ls"

pass=0 skip=0 fail=0
test_path="$root/bin:$build_root/src:$source_root/src:$gnu_prefix/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
loader_env=()
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    test_path="$root/bin:$build_root/src:$source_root/src:$gnu_prefix/bin:$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:/usr/bin:/bin"
    [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
        loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    ln -sf "$RBOX_GNU_HOST_ROOT/usr/bin/gawk" "$root/bin/awk"
fi
common_env=(env LC_ALL=C TZ=UTC0
    PATH="$test_path" "${loader_env[@]}"
    PERL5LIB="$test_perl5lib" abs_srcdir="$source_root" srcdir="$source_root"
    top_srcdir="$source_root" abs_top_srcdir="$source_root"
    abs_top_builddir="$root/build" built_programs='sort getlimits test printf ls'
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=fr_FR.utf8
    RUN_EXPENSIVE_TESTS="${RBOX_GNU_RUN_EXPENSIVE:-no}"
    RUN_VERY_EXPENSIVE_TESTS="${RBOX_GNU_RUN_VERY_EXPENSIVE:-no}"
    AWK=awk PERL=perl SHELL=/bin/bash)
record()
{
    local name=$1 status=$2 log=$3
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/sort/$name"
            sed -n '/skipped test:/p;/requires /p;/missing prerequisite/p' "$log" | tail -n 4 ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/sort/$name"
           sed -n '1,320p' "$log" ;;
    esac
}
run_shell()
{
    local file=$1 name status=0
    name=${file##*/}
    mkdir "$root/$name.run"
    if [[ $name == sort-exit-early.sh && $(id -u) == 0 ]] && command -v setpriv >/dev/null; then
        chmod 755 "$root" "$root/bin" "$root/build" "$root/build/src" "$root/$name.run"
        chown nobody:nogroup "$root/$name.run"
        (cd "$root/$name.run" && setpriv --reuid=nobody --regid=nogroup --clear-groups \
            "${common_env[@]}" timeout 180s /bin/bash "$file") \
            >"$root/$name.log" 2>&1 || status=$?
    else
        (cd "$root/$name.run" && "${common_env[@]}" timeout 180s /bin/bash "$file") \
            >"$root/$name.log" 2>&1 || status=$?
    fi
    record "$name" "$status" "$root/$name.log"
}
run_perl()
{
    local file=$1 name status=0
    name=${file##*/}
    mkdir "$root/$name.run"
    (cd "$root/$name.run" && "${common_env[@]}" timeout 300s \
        perl -MCuSkip -MCoreutils "$file") >"$root/$name.log" 2>&1 || status=$?
    record "$name" "$status" "$root/$name.log"
}

run_perl "$source_root/tests/sort/sort.pl"
run_perl "$source_root/tests/sort/sort-files0-from.pl"
run_perl "$source_root/tests/sort/sort-merge.pl"
for file in "$source_root"/tests/sort/*.sh; do run_shell "$file"; done
echo "GNU sort original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
