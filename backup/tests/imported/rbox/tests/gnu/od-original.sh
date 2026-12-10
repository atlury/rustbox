#!/bin/bash
# Run GNU Coreutils 9.11's complete original od regression directory against
# the native Rbox implementation.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

[[ -f /etc/apk/repositories ]] || { echo "od-original: refusing to run outside the apk.static chroot" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/od ]] || exit 2
work=$(mktemp -d /tmp/rbox-od-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/od"
ln -s "$source_root/src/getlimits" "$work/build/src/getlimits"
for dependency in cat cmp env printf sed seq tail tr wc; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=od LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='od cat cmp env printf sed seq tail tr wc' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$source_root/lib/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
run_shell()
{
    local name=$1 status=0
    mkdir -p "$work/$name/src"
    cp "$rbox" "$work/$name/src/od"
    (cd "$work/$name" && common_env /bin/bash -c \
        'hash -p "$1" od; . "$2"' sh "$work/$name/src/od" \
        "$source_root/tests/od/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1));;
        *) fail=$((fail + 1)); echo "FAIL original tests/od/$name.sh"; sed -n '1,720p' "$work/$name.log";;
    esac
}

mkdir "$work/od.pl"
status=0
(cd "$work/od.pl" && common_env perl -w -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(od.pl)" "$source_root/tests/od/od.pl") >"$work/od.pl.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1));;
    77) skip=$((skip + 1));;
    *) fail=$((fail + 1)); echo 'FAIL original tests/od/od.pl'; sed -n '1,720p' "$work/od.pl.log";;
esac

for name in big-w od-N od-endian od-float od-j od-multiple-t od-x8; do
    run_shell "$name"
done

echo "GNU od original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
