#!/bin/sh
# Run GNU Coreutils 9.11's complete original date regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "date-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[ -x "$rbox" ] && [ -f "$source_root/tests/date/date.pl" ] || exit 2
command -v perl >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-date-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/date"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=date LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs=date srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
        CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none \
        PERL=perl SHELL=/bin/sh "$@"
}

pass=0
skip=0
for perl_test in date.pl date-next-dow.pl; do
    name=${perl_test%.pl}
    mkdir "$work/$name"
    if (cd "$work/$name" && common_env timeout 120s perl -w \
            -I"$source_root/tests" -MCuSkip -MCoreutils \
            -M"CuTmpdir qw($perl_test)" "$source_root/tests/date/$perl_test") \
        >"$work/$name.log" 2>&1; then
        pass=$((pass + 1))
    else
        echo "FAIL original tests/date/$perl_test"
        sed -n '1,260p' "$work/$name.log"
        exit 1
    fi
done

for name in date-debug date-ethiopia date-iran date-locale-hour date-sec \
    date-thailand date-tz percent-percent reference resolution; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 120s /bin/sh \
        "$source_root/tests/date/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) echo "FAIL original tests/date/$name.sh"
           sed -n '1,260p' "$work/$name.log"; exit 1 ;;
    esac
done

echo "GNU date original: $pass pass, $skip unavailable-locale/data skip, 0 fail"
