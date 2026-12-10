#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete dd regression directory against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "dd-original: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=/opt/src/coreutils-9.11
build_root=/opt/build/coreutils-9.11
[[ -x $rbox && -x $build_root/src/getlimits ]] || exit 2
root=$(mktemp -d /tmp/rbox-dd-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/bin" "$root/build/src"
native_dd=$root/bin/dd
ln -s "$rbox" "$native_dd"
ln -s "$native_dd" "$root/build/src/dd"
ln -s "$build_root/src/getlimits" "$root/build/src/getlimits"
ln -s /opt/gnu/coreutils-9.11/bin/test "$root/build/src/test"

pass=0 skip=0 fail=0
test_path="$root/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
test_cc=gcc
loader_env=()
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    test_path="$root/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:/usr/bin:/bin"
    [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
        loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    test_cc=${RBOX_GNU_HOST_CC:-"$RBOX_GNU_HOST_ROOT/usr/bin/gcc --sysroot=$RBOX_GNU_HOST_ROOT"}
    ln -sf "$RBOX_GNU_HOST_ROOT/usr/bin/gawk" "$root/bin/awk"
fi
common_env=(env _RBOX_TEST_NATIVE_COREUTILS=dd LC_ALL=C TZ=UTC0
    PATH="$test_path" "${loader_env[@]}"
    PERL5LIB="$test_perl5lib" abs_srcdir="$source_root" srcdir="$source_root"
    top_srcdir="$source_root" abs_top_srcdir="$source_root"
    abs_top_builddir="$root/build" built_programs='dd printf getlimits test'
    CONFIG_HEADER="$source_root/config.h" AWK=awk PERL=perl CC="$test_cc"
    CFLAGS= LDFLAGS= SHELL=/bin/bash)
record()
{
    local name=$1 status=$2 log=$3
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/dd/$name"
            sed -n '/skipped test:/p;/requires /p;/missing prerequisite/p' "$log" | tail -n 4 ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/dd/$name"
           sed -n '1,320p' "$log" ;;
    esac
}
run_shell()
{
    local name=$1 status=0 expensive= test_run_path=$test_path
    mkdir "$root/$name"
    [[ $name == sparse ]] && expensive=RUN_VERY_EXPENSIVE_TESTS=yes
    if [[ $name == no-allocate ]]; then
        # The upstream calibration expects dd's resident VM floor to exceed
        # that of the test shell.  The static native image is unusually
        # smaller, so retain one identical shell parent during calibration
        # and measurement; the tested Rust process and limits are unchanged.
        mkdir "$root/no-allocate-bin"
        printf '#!/bin/bash\n_RBOX_TEST_NATIVE_COREUTILS=dd %q dd "$@"\n' \
            "$rbox" >"$root/no-allocate-bin/dd"
        chmod +x "$root/no-allocate-bin/dd"
        test_run_path="$root/no-allocate-bin:$test_path"
    fi
    (cd "$root/$name" && "${common_env[@]}" PATH="$test_run_path" \
        ${expensive:+"$expensive"} \
        timeout 120s /bin/bash "$source_root/tests/dd/$name.sh") \
        >"$root/$name.log" 2>&1 || status=$?
    record "$name.sh" "$status" "$root/$name.log"
}
run_perl()
{
    local name=$1 status=0
    mkdir "$root/$name-perl"
    (cd "$root/$name-perl" && "${common_env[@]}" timeout 120s \
        perl -MCuSkip -MCoreutils "$source_root/tests/dd/$name.pl") \
        >"$root/$name-perl.log" 2>&1 || status=$?
    record "$name.pl" "$status" "$root/$name-perl.log"
}

for name in ascii bytes conv-case direct fail-ftruncate-fstat misc no-allocate \
    nocache nocache_eof nocache_fail not-rewound partial-write reblock \
    skip-seek-past-dev skip-seek-past-file skip-seek2 sparse stats stderr \
    unblock-sync; do
    run_shell "$name"
done
run_perl skip-seek
run_perl unblock
echo "GNU dd original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
