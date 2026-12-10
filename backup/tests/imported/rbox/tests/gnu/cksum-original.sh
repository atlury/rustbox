#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete unchanged cksum regression set.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11-single}
[[ -x $rbox && -f $source_root/tests/cksum/cksum.sh \
    && -x $build_root/src/getlimits && -f $build_root/lib/config.h \
    && -x /usr/bin/perl && -x /usr/bin/strace ]] || exit 2

work=$(mktemp -d /tmp/rbox-cksum-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/cksum"

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=cksum LC_ALL=C TZ=UTC0 \
        PATH="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
        built_programs='cksum b2sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum sum shuf stat seq date od cut tr cat tee printf env timeout' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl \
        CONFIG_SHELL=/bin/bash SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
run_shell()
{
    local name=$1 status
    mkdir "$work/$name"
    ln -s "$work/bin" "$work/$name/src"
    set +e
    (cd "$work/$name" && exec 9>&2 && common_env timeout 300s \
        /bin/bash "$source_root/tests/cksum/$name.sh")
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) echo "GNU cksum original: $name failed (status=$status)" >&2; fail=$((fail + 1)) ;;
    esac
}

for name in cksum cksum-a cksum-c cksum-base64-untagged cksum-raw cksum-sha3; do
    run_shell "$name"
done

mkdir "$work/cksum-base64"
set +e
(cd "$work/cksum-base64" && common_env timeout 300s perl -w \
    -I"$source_root/tests" -MCuSkip -MCoreutils \
    -M'CuTmpdir qw(cksum-base64.pl)' \
    "$source_root/tests/cksum/cksum-base64.pl")
status=$?
set -e
case $status in
    0) pass=$((pass + 1)) ;;
    77) skip=$((skip + 1)) ;;
    *) echo "GNU cksum original: cksum-base64.pl failed (status=$status)" >&2; fail=$((fail + 1)) ;;
esac

echo "GNU cksum original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
