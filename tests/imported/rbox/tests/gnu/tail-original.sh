#!/bin/sh
# Run GNU Coreutils 9.11's complete original tail regression directory.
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
    config_header=/opt/build/coreutils-9.11-single/lib/config.h
fi
[ -x "$rbox" ] && [ -d "$source_root/tests/tail" ] \
    && [ -f "$config_header" ] || exit 2

work=$(mktemp -d /tmp/rbox-tail-original.XXXXXX) || exit 2
if [ "${RBOX_GNU_KEEP_WORK:-0}" = 1 ]; then
    trap 'echo "GNU tail original: preserved $work" >&2' EXIT
else
    trap 'rm -rf "$work"' EXIT HUP INT TERM
fi
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/tail"
ln -s "$rbox" "$work/build/src/tail"
ln -s "$repo_root/tests/gnu/getconf-pagesize.sh" "$work/bin/getconf"
ln -s "$repo_root/tests/gnu/ps-state.sh" "$work/bin/ps"
ln -s "$build_root/src/getlimits" "$work/bin/getlimits"
# The bootstrap /tools/strace name is Rbox's structural placeholder, not a
# syscall tracer.  Make GNU's unchanged require_strace_ probe fail cleanly so
# tracer-dependent tests report their real prerequisite status.
ln -s /opt/gnu/coreutils-9.11/bin/false "$work/bin/strace"
for dependency in basename cat chmod cp cut date dd dirname env expr grep head \
    kill ln ls mkdir mkfifo mv printf pwd readlink rm rmdir sed seq sleep sort \
    stat sync tac tee test timeout touch tr truncate wc yes; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=tail LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/opt/host-tools:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='tail basename cat chmod cp cut date dd dirname env expr grep head kill ln ls mkdir mkfifo mv printf pwd readlink rm rmdir sed seq sleep sort stat sync tac tee test timeout touch tr truncate wc yes' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$config_header" AWK=awk PERL=perl \
        CONFIG_SHELL=/bin/bash SHELL=/bin/bash RUN_EXPENSIVE_TESTS=yes \
        KEEP="${RBOX_GNU_TEST_KEEP:-no}" "$@"
}

pass=0 skip=0 fail=0
run_test()
{
    name=$1 kind=$2
    mkdir "$work/$name"
    status=0
    if [ "$kind" = perl ]; then
        if ! PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
            command -v perl >/dev/null 2>&1; then
            skip=$((skip + 1))
            echo "GNU tail original: $name.pl prerequisite skip (run tail-original-perl.sh on the host)"
            return
        fi
        (cd "$work/$name" && common_env timeout 180s perl -w \
            -I"$source_root/tests" -MCuSkip -MCoreutils \
            -M"CuTmpdir qw($name.pl)" "$source_root/tests/tail/$name.pl") \
            >"$work/$name.log" 2>&1 || status=$?
    else
        (cd "$work/$name" && common_env timeout 180s /bin/bash \
            "$source_root/tests/tail/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    fi
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "GNU tail original: $name prerequisite skip"
            sed -n '1,220p' "$work/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/tail/$name.$kind"
           sed -n '1,360p' "$work/$name.log" ;;
    esac
}

if [ "$#" -gt 0 ]; then
    for name in "$@"; do
        if [ "$name" = tail ]; then run_test tail perl; else run_test "$name" sh; fi
    done
else
run_test tail perl
for name in append-only end-of-device inotify-race inotify-race2 basic-seek \
    inotify-hash-abuse inotify-hash-abuse2 F-vs-missing F-vs-rename F-headers \
    descriptor-vs-rename inotify-rotate inotify-rotate-resources \
    inotify-dir-recreate inotify-only-regular assert tail-sysfs tail-n0f \
    overlay-headers pid pid-pipe wait retry symlink tail-c truncate assert-2 \
    big-4gb debug flush-initial follow-name follow-stdin pipe-f pipe-f2 \
    proc-ksyms start-middle; do
    run_test "$name" sh
done
fi

echo "GNU tail original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
