#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original tests/nice corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || { echo "nice-original: chroot required" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox ]] || exit 2
root=$(mktemp -d /tmp/rbox-nice-original.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/bin"; ln -s "$rbox" "$root/bin/nice"
current_nice=$(/opt/gnu/coreutils-9.11/bin/nice)
nice_adjustment=$((-current_nice))
pass=0 skip=0 fail=0
for name in nice nice-fail; do
    mkdir "$root/$name"; status=0
    (cd "$root/$name" && env _RBOX_TEST_NATIVE_COREUTILS=nice LC_ALL=C TZ=UTC0 \
        PATH="$root/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
        built_programs='nice env true false getlimits' srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
        CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
        /opt/gnu/coreutils-9.11/bin/nice -n "$nice_adjustment" \
        timeout 120s /bin/bash "$source_root/tests/nice/$name.sh") \
        >"$root/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "GNU nice original: $name prerequisite skip"; sed -n '1,120p' "$root/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/nice/$name.sh"; sed -n '1,280p' "$root/$name.log" ;;
    esac
done
echo "GNU nice original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
