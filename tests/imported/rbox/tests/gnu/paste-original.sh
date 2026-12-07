#!/bin/sh
# Run GNU Coreutils 9.11's complete original paste regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "paste-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
perl=${RBOX_GNU_PERL:-perl}
[ -x "$rbox" ] && [ -d "$source_root/tests/paste" ] || exit 2
command -v "$perl" >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-paste-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/paste"
ln -s "$rbox" "$work/build/src/paste"
for dependency in cat cmp cut env printf sed timeout tr; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=paste LC_ALL=C TZ=UTC0 \
        LOCALE_FR_UTF8=C.UTF-8 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='paste cat cmp cut env printf sed timeout tr' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$source_root/config.h" AWK=awk PERL="$perl" \
        SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
name=paste
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 180s "$perl" -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M"CuTmpdir qw(paste.pl)" "$source_root/tests/paste/paste.pl") \
    >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)) ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/paste/paste.pl"
       sed -n '1,520p' "$work/$name.log" ;;
esac

name=multi-byte
mkdir "$work/$name"
status=0
(cd "$work/$name" && common_env timeout 180s /bin/bash \
    "$source_root/tests/paste/multi-byte.sh") >"$work/$name.log" 2>&1 || status=$?
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)) ;;
    *) fail=$((fail + 1)); echo "FAIL original tests/paste/multi-byte.sh"
       sed -n '1,520p' "$work/$name.log" ;;
esac

echo "GNU paste original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
