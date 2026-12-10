#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original fold regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[ -f /etc/apk/repositories ] || {
    echo "fold-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/fold && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-fold-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/fold"
ln -s "$rbox" "$work/build/src/fold"
for dependency in cat env head printf sort tail timeout tr uniq wc yes; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

test_path="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
locale_path=${RBOX_GNU_LOCPATH:-}
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    locale_path=${locale_path:-$RBOX_GNU_HOST_ROOT/usr/lib/locale}
    for command in perl gawk; do
        printf '#!/bin/bash\nexec %q --library-path %q %q "$@"\n' \
            "$host_loader" "$host_library_path" \
            "$RBOX_GNU_HOST_ROOT/usr/bin/$command" >"$work/bin/$command"
        chmod +x "$work/bin/$command"
    done
    ln -s gawk "$work/bin/awk"
fi
[[ -n $locale_path && -d $locale_path ]] || {
    echo "fold-original: configured glibc locale data is required" >&2
    exit 2
}

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=fold LC_ALL=C TZ=UTC0 \
        LOCALE_FR_UTF8=C.UTF-8 LOCPATH="$locale_path" \
        PATH="$test_path" PERL5LIB="$test_perl5lib" \
        built_programs='fold cat env head printf sort tail timeout tr uniq wc yes' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
name=fold
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 180s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(fold.pl)" "$source_root/tests/fold/fold.pl") \
    >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)); echo "SKIP original tests/fold/fold.pl"
        tail -n 8 "$work/$name.log" ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/fold/fold.pl"
       sed -n '1,360p' "$work/$name.log" ;;
esac

for name in fold-characters fold-nbsp fold-spaces fold-zero-width multiple-files; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/fold/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/fold/$name.sh"
            tail -n 8 "$work/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/fold/$name.sh"
           sed -n '1,360p' "$work/$name.log" ;;
    esac
done

echo "GNU fold original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
