#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original fmt regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[ -f /etc/apk/repositories ] || {
    echo "fmt-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/fmt && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-fmt-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/fmt"
ln -s "$rbox" "$work/build/src/fmt"
for dependency in cat env printf seq sleep sort timeout wc; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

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
fi

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=fmt LC_ALL=C TZ=UTC0 \
        LOCALE_FR_UTF8=C.UTF-8 PATH="$test_path" PERL5LIB="$test_perl5lib" \
        built_programs='fmt cat env printf seq sleep sort timeout wc' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
name=base
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 120s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(base.pl)" "$source_root/tests/fmt/base.pl") \
    >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)); echo "SKIP original tests/fmt/base.pl"
        tail -n 8 "$work/$name.log" ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/fmt/base.pl"
       sed -n '1,320p' "$work/$name.log" ;;
esac

for name in goal-option long-line non-space width; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 120s /bin/bash \
        "$source_root/tests/fmt/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/fmt/$name.sh"
            tail -n 8 "$work/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/fmt/$name.sh"
           sed -n '1,320p' "$work/$name.log" ;;
    esac
done

echo "GNU fmt original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
