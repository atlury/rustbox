#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/readlink corpus.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "readlink-original: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/readlink ]] || exit 2
root=$(mktemp -d /tmp/rbox-readlink-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/bin"
cp "$rbox" "$root/bin/readlink"
chmod 755 "$root/bin/readlink"
ln -s /opt/gnu/coreutils-9.11/bin/pwd "$root/bin/pwd"
pass=0 skip=0 fail=0
for script in can-e can-f can-m multi readlink-fp-loop readlink-posix readlink-root rl-1; do
    mkdir "$root/$script"
    status=0
    (cd "$root/$script" && env _RBOX_TEST_NATIVE_COREUTILS=readlink LC_ALL=C TZ=UTC0 \
        PATH="$root/bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
        built_programs='readlink pwd' srcdir="$source_root" top_srcdir="$source_root" \
        abs_srcdir="$source_root" abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
        CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
        timeout 120s /bin/bash "$source_root/tests/readlink/$script.sh") \
        >"$root/$script.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "GNU readlink original: $script prerequisite skip"; sed -n '1,160p' "$root/$script.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/readlink/$script.sh"; sed -n '1,280p' "$root/$script.log" ;;
    esac
done
echo "GNU readlink original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
