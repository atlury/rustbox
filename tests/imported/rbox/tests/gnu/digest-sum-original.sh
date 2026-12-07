#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original md5sum/SHA regression set.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/cksum ]] || exit 2
work=$(mktemp -d /tmp/rbox-digest-original.XXXXXX) || exit 2
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
pass=0 skip=0 fail=0

common_env()
{
    env LC_ALL=C TZ=UTC0 \
        PATH="${RBOX_GNU_TEST_PATH:-$prefix/bin:/usr/bin:/bin}" \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$build_root" CONFIG_HEADER="$build_root/lib/config.h" \
        built_programs="${RBOX_GNU_BUILT_PROGRAMS:-}" \
        AWK=awk PERL=perl CC="${CC:-cc}" SHELL=/bin/bash "$@"
}

run_perl()
{
    local test=$1 command=$2 status=0 case_dir
    case_dir="$work/${test%.pl}"
    mkdir -p "$case_dir/bin"
    cp "$rbox" "$case_dir/bin/$command"
    (cd "$case_dir" && _RBOX_TEST_NATIVE_COREUTILS="$command" \
        RBOX_GNU_TEST_PATH="$case_dir/bin:$prefix/bin:/usr/bin:/bin" \
        RBOX_GNU_BUILT_PROGRAMS="$command" \
        common_env perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw($test)" "$source_root/tests/cksum/$test") \
        >"$case_dir.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1)); echo "SKIP original tests/cksum/$test"; sed -n '1,120p' "$case_dir.log";;
        *) fail=$((fail + 1)); echo "FAIL original tests/cksum/$test"; sed -n '1,720p' "$case_dir.log";;
    esac
}

run_shell()
{
    local test=$1 status=0 case_dir
    case_dir="$work/${test%.sh}"
    mkdir -p "$case_dir/src"
    cp "$rbox" "$case_dir/src/md5sum"
    (cd "$case_dir" && _RBOX_TEST_NATIVE_COREUTILS=md5sum \
        RBOX_GNU_BUILT_PROGRAMS=md5sum \
        common_env /bin/bash "$source_root/tests/cksum/$test") \
        >"$case_dir.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1)); echo "SKIP original tests/cksum/$test"; sed -n '1,120p' "$case_dir.log";;
        *) fail=$((fail + 1)); echo "FAIL original tests/cksum/$test"; sed -n '1,720p' "$case_dir.log";;
    esac
}

run_perl md5sum.pl md5sum
run_perl md5sum-newline.pl md5sum
run_perl sha1sum.pl sha1sum
run_perl sha1sum-vec.pl sha1sum
run_perl sha224sum.pl sha224sum
run_perl sha256sum.pl sha256sum
run_perl sha384sum.pl sha384sum
run_perl sha512sum.pl sha512sum
run_shell md5sum-bsd.sh
run_shell md5sum-parallel.sh

echo "GNU digest sums original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
