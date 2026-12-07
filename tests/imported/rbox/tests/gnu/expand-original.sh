#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original expand regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[ -f /etc/apk/repositories ] || {
    echo "expand-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/expand && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-expand-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/expand"
ln -s "$rbox" "$work/build/src/expand"

test_path="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    for command in perl gawk; do
        printf '#!/bin/bash\nexec %q --library-path %q %q "$@"\n' \
            "$host_loader" "$host_library_path" \
            "$RBOX_GNU_HOST_ROOT/usr/bin/$command" >"$work/bin/$command"
        chmod +x "$work/bin/$command"
    done
    ln -s gawk "$work/bin/awk"
    printf '#!/bin/bash\nexport LOCPATH=%q\nexec %q --library-path %q %q "$@"\n' \
        "$RBOX_GNU_HOST_ROOT/usr/lib/locale" "$host_loader" "$host_library_path" \
        /opt/gnu/coreutils-9.11/bin/printf >"$work/bin/printf"
    chmod +x "$work/bin/printf"
else
    ln -s /opt/gnu/coreutils-9.11/bin/printf "$work/bin/printf"
fi
ln -s ../../bin/printf "$work/build/src/printf"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=expand LC_ALL=C TZ=UTC0 \
        PATH="$test_path" PERL5LIB="$test_perl5lib" \
        built_programs='expand printf' srcdir="$source_root" \
        abs_srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk \
        LOCALE_FR_UTF8=C.UTF-8 PERL=perl SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0

name=expand
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 120s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(expand.pl)" "$source_root/tests/expand/expand.pl") \
    >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)); echo "SKIP original tests/expand/expand.pl"
        tail -n 8 "$work/$name.log" ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/expand/expand.pl"
       sed -n '1,320p' "$work/$name.log" ;;
esac

for name in mb bounded-memory; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 120s /bin/bash \
        "$source_root/tests/expand/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/expand/$name.sh"
            tail -n 8 "$work/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/expand/$name.sh"
           sed -n '1,320p' "$work/$name.log"
           if [[ $name == mb ]]; then
               if [[ -f $work/$name/exp && -f $work/$name/out ]]; then
                   diff -u "$work/$name/exp" "$work/$name/out" || :
               fi
               for expected in "$work/$name"/gt-*/exp; do
                   [[ -f $expected && -f ${expected%/exp}/out ]] || continue
                   diff -u "$expected" "${expected%/exp}/out" || :
               done
           fi ;;
    esac
done

echo "GNU expand original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
