#!/bin/sh
# Run all original GNU Coreutils 9.11 csplit regression files against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

[ -f /etc/apk/repositories ] || {
    echo "csplit-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[ -x "$rbox" ] && [ -f "$source_root/tests/csplit/csplit.sh" ] || exit 2
[ -c /dev/full ] || {
    echo "csplit-original: /dev/full character device is required" >&2
    exit 2
}
command -v perl >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-csplit-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/csplit"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=csplit LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs=csplit srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$source_root" \
        CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none \
        PERL=perl SHELL=/bin/sh "$@"
}

pass=0
for name in csplit csplit-1000 csplit-heap csplit-io-err; do
    mkdir "$work/$name"
    if (cd "$work/$name" && common_env /bin/sh "$source_root/tests/csplit/$name.sh") \
        >"$work/$name.log" 2>&1; then
        pass=$((pass + 1))
    else
        echo "FAIL original tests/csplit/$name.sh"
        sed -n '1,220p' "$work/$name.log"
        exit 1
    fi
done

mkdir "$work/csplit-suppress-matched"
if (cd "$work/csplit-suppress-matched" && common_env perl -w \
        -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M"CuTmpdir qw(csplit-suppress-matched.pl)" \
        "$source_root/tests/csplit/csplit-suppress-matched.pl") \
    >"$work/csplit-suppress-matched.log" 2>&1; then
    pass=$((pass + 1))
else
    echo "FAIL original tests/csplit/csplit-suppress-matched.pl"
    sed -n '1,220p' "$work/csplit-suppress-matched.log"
    exit 1
fi

echo "GNU csplit original: $pass pass, 0 fail"
