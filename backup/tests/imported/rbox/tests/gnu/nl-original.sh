#!/bin/sh
# Run GNU Coreutils 9.11's complete original nl regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "nl-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=/src/target/release/rbox
source_root=/opt/src/coreutils-9.11
[ -x "$rbox" ] && [ -d "$source_root/tests/nl" ] || exit 2

work=$(mktemp -d /tmp/rbox-nl-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/nl"
ln -s "$rbox" "$work/build/src/nl"
for program in /opt/gnu/coreutils-9.11/bin/*; do
    name=${program##*/}
    [ "$name" = nl ] || ln -s "$program" "$work/bin/$name"
done
locale_assignment=
if [ -n "${RBOX_GNU_HOST_ROOT:-}" ]; then
    locale_assignment="LOCPATH=$RBOX_GNU_HOST_ROOT/usr/lib/locale"
fi

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=nl LC_ALL=C TZ=UTC0 \
        LOCALE_FR_UTF8=C.UTF-8 \
        ${locale_assignment:+"$locale_assignment"} \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='cat cmp env expr nl printf sed test timeout tr' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$source_root/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
for name in nl multibyte multiple-files; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/nl/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/nl/$name.sh"
           sed -n '1,620p' "$work/$name.log" ;;
    esac
done

echo "GNU nl original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
