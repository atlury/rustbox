#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original env regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[ -f /etc/apk/repositories ] || {
    echo "env-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] && [ -d "$source_root/tests/env" ] &&
    [ -f "$build_root/lib/config.h" ] || exit 2

work=$(mktemp -d /tmp/rbox-env-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/env"
ln -s "$rbox" "$work/build/src/env"
for dependency in echo pwd nice printenv seq test timeout printf; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
ln -s /opt/gnu/coreutils-9.11/bin/printf "$work/build/src/printf"

test_path="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
test_cc=gcc
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    test_cc=${RBOX_GNU_HOST_CC:-"$RBOX_GNU_HOST_ROOT/usr/bin/gcc --sysroot=$RBOX_GNU_HOST_ROOT"}
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    for command in perl gawk; do
        printf '#!/bin/bash\nexec %q --library-path %q %q "$@"\n' \
            "$host_loader" "$host_library_path" \
            "$RBOX_GNU_HOST_ROOT/usr/bin/$command" >"$work/bin/$command"
        chmod +x "$work/bin/$command"
    done
    ln -s gawk "$work/bin/awk"
fi

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=env LC_ALL=C TZ=UTC0 PATH="$test_path" \
        PERL5LIB="$test_perl5lib" \
        CC="$test_cc" CFLAGS= LDFLAGS= \
        built_programs='env pwd nice printenv seq test timeout printf' \
        srcdir="$source_root" abs_srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
for name in env env-null env-signal-handler env-S-script; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 120s /bin/bash \
        "$source_root/tests/env/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/env/$name.sh"
            tail -n 8 "$work/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/env/$name.sh"
           sed -n '1,300p' "$work/$name.log" ;;
    esac
done

name=env-S
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 120s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(env-S.pl)" "$source_root/tests/env/env-S.pl") \
    >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)); echo "SKIP original tests/env/env-S.pl"
        tail -n 8 "$work/$name.log" ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/env/env-S.pl"
       sed -n '1,300p' "$work/$name.log" ;;
esac

echo "GNU env original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
