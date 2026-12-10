#!/bin/sh
# Run GNU Coreutils 9.11's complete safe original test regression corpus.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
if [ ! -f "$config_header" ]; then
    config_header=/opt/build/coreutils-9.11-single/lib/config.h
fi
[ -x "$rbox" ] && [ -d "$source_root/tests/test" ] \
    && [ -f "$config_header" ] || exit 2
work=$(mktemp -d /tmp/rbox-test-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
cp "$rbox" "$work/rbox"
chmod 755 "$work" "$work/rbox"
ln -s "$work/rbox" "$work/bin/test"
ln -s "$work/rbox" "$work/build/src/test"
for dependency in cat chmod cmp cp env expr ln mkdir printf rm sort stat tail touch; do
    ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=test LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/opt/host-tools:/tools:/tools/bin:/usr/bin:/bin" \
        built_programs='test cat chmod cmp cp env expr ln mkdir printf rm sort stat tail touch' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$config_header" \
        AWK=awk PERL=perl CONFIG_SHELL=/bin/bash SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
if PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin" \
    command -v perl >/dev/null 2>&1; then
    for name in test.pl test-diag.pl; do
        mkdir "$work/$name"
        status=0
        (cd "$work/$name" && common_env timeout 240s perl -w -I"$source_root/tests" \
            -MCuSkip -MCoreutils -M"CuTmpdir qw($name)" "$source_root/tests/test/$name") \
            >"$work/$name.log" 2>&1 || status=$?
        case $status in
            0) pass=$((pass + 1));;
            77) skip=$((skip + 1));;
            *) fail=$((fail + 1)); echo "FAIL original tests/test/$name"; sed -n '1,720p' "$work/$name.log";;
        esac
    done
else
    skip=$((skip + 2))
    echo "GNU test original: Perl prerequisites skip (run test-original-perl.sh on the host)"
fi
for name in test-N.sh test-file.sh; do
    mkdir "$work/$name"
    status=0
    privilege_drop=
    if [ "$name" = test-file.sh ] && [ "$(id -u)" = 0 ] \
        && command -v setpriv >/dev/null 2>&1; then
        chown nobody:nogroup "$work/$name"
        privilege_drop='setpriv --reuid=nobody --regid=nogroup --clear-groups'
    fi
    # shellcheck disable=SC2086 -- intentionally expand the optional command prefix.
    (cd "$work/$name" && common_env timeout 240s $privilege_drop \
        /bin/bash "$source_root/tests/test/$name") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1)); echo "GNU test original: $name prerequisite skip"; sed -n '1,220p' "$work/$name.log";;
        *) fail=$((fail + 1)); echo "FAIL original tests/test/$name"; sed -n '1,720p' "$work/$name.log";;
    esac
done
echo "GNU test original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
