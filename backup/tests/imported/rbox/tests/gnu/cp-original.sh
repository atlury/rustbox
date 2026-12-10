#!/bin/sh
# Run the complete safe GNU Coreutils 9.11 tests/cp corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

[ -f /etc/apk/repositories ] || {
    echo "cp-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
[ -x "$rbox" ] && [ -d "$source_root/tests/cp" ] || exit 2

work=$(mktemp -d /tmp/rbox-cp-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
pass=0 skip=0 fail=0

# These cases require mounts, injected races, procfs behavior, intentionally
# huge link tables, potentially blocking FIFOs, or performance-sized data.
# They are retained and named here so an upstream addition cannot silently
# disappear from the accounting.
for test_path in "$source_root"/tests/cp/*.sh; do
    name=${test_path##*/}; name=${name%.sh}
    case "$name" in
        abuse|cp-a-selinux|cp-mv-enotsup-xattr|cross-dev-symlink|\
        existing-perm-race|file-perm-race|\
        link-heap|nfs-removal-race|parent-perm-race|proc-short-read|proc-zero-len|\
        sparse-perf|sparse-to-pipe)
            echo "SKIP $name (isolated mount/race/proc/performance classification)"
            skip=$((skip + 1))
            continue
            ;;
    esac

    run=$work/$name
    mkdir -p "$run/src" || exit 2
    ln -s "$rbox" "$run/src/cp" || exit 2
    cd "$run" || exit 2
    PATH="$run/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    _RBOX_TEST_NATIVE_COREUTILS=cp built_programs='cp mv' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_srcdir="$source_root" abs_top_srcdir="$source_root" \
    abs_top_builddir="$run" CONFIG_HEADER="$source_root/lib/config.h" \
    NON_ROOT_USERNAME=+65534:+65534 NON_ROOT_GID=65534 \
    LOCALE_FR_UTF8=none PERL=perl SHELL=/bin/sh \
        timeout 60s /bin/sh "$test_path" >stdout 2>stderr 9>&2
    status=$?
    case $status in
        0) echo "PASS $name"; pass=$((pass + 1)) ;;
        77) echo "SKIP $name (upstream prerequisite unavailable)"; skip=$((skip + 1)) ;;
        *)
            echo "FAIL $name status=$status"
            sed -n '1,160p' stdout
            sed -n '1,160p' stderr
            fail=$((fail + 1))
            ;;
    esac
done

total=$((pass + skip + fail))
echo "GNU cp original: $pass pass, $skip classified skip, $fail fail ($total upstream tests)"
[ "$total" -eq 66 ] && [ "$fail" -eq 0 ]
