#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete ls regression directory against Rbox.
# Copyright (C) 1998-2026 Free Software Foundation, Inc.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "ls-original: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/ls ]] || exit 2
root=$(mktemp -d /tmp/rbox-ls-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/bin" "$root/build/src"
native_ls=$root/bin/ls
ln -s "$rbox" "$native_ls"
ln -s "$native_ls" "$root/build/src/ls"
for dependency in cat chmod chown cmp env expr find grep head ln mkdir mkfifo printf pwd readlink rm sed sleep sort stat tail test timeout touch tr uname uniq wc; do
    [[ -x /opt/gnu/coreutils-9.11/bin/$dependency ]] && \
        ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$root/bin/$dependency"
done

common_env=(env LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=ls
    PATH="$root/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
    PERL5LIB="$source_root/tests" abs_srcdir="$source_root" srcdir="$source_root"
    top_srcdir="$source_root" abs_top_srcdir="$source_root"
    abs_top_builddir="$root/build" built_programs='ls cat chmod chown cmp env expr find grep head ln mkdir mkfifo printf pwd readlink rm sed sleep sort stat tail test timeout touch tr uname uniq wc'
    CONFIG_HEADER="$source_root/config.h" AWK=awk PERL=perl SHELL=/bin/bash
    RUN_VERY_EXPENSIVE_TESTS=no)
pass=0 skip=0 fail=0
record()
{
    local name=$1 status=$2 log=$3
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/ls/$name"
           sed -n '1,240p' "$log" ;;
    esac
}
run_shell()
{
    local file=$1 name status=0
    name=${file##*/}
    mkdir "$root/$name.run"
    (cd "$root/$name.run" && "${common_env[@]}" timeout 180s /bin/bash "$file") \
        >"$root/$name.log" 2>&1 || status=$?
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

run_perl "$source_root/tests/ls/ls-misc.pl"
for file in "$source_root"/tests/ls/*.sh; do run_shell "$file"; done
echo "GNU ls original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
