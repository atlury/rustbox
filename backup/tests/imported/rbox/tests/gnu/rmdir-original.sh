#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/rmdir corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox ]] || exit 2
run_as=${RBOX_GNU_RUN_AS:-}
if [[ $(id -u) -eq 0 && -z $run_as ]]; then run_as=nobody; fi
[[ -z $run_as ]] || id "$run_as" >/dev/null 2>&1 || exit 2
root=$(mktemp -d /tmp/rbox-rmdir-original.XXXXXX)
trap 'chmod -R u+rwx "$root" 2>/dev/null || :; rm -rf -- "$root"' EXIT HUP INT TERM
chmod 755 "$root"; mkdir "$root/bin"; cp "$rbox" "$root/bin/rmdir"; chmod 755 "$root/bin/rmdir"
tests=(fail-perm ignore symlink-errors t-slash)
pass=0 skip=0 fail=0
for name in "${tests[@]}"; do
    mkdir "$root/$name"; chmod 777 "$root/$name"; status=0
    [[ -z $run_as ]] || chown "$run_as" "$root/$name"
    printf -v test_command \
        'export _RBOX_TEST_NATIVE_COREUTILS=rmdir LC_ALL=C TZ=UTC0 PATH=%q built_programs=rmdir srcdir=%q top_srcdir=%q abs_top_srcdir=%q abs_top_builddir=%q CONFIG_HEADER=%q LOCALE_FR_UTF8=none SHELL=/bin/bash; cd %q && exec /bin/bash %q' \
        "$root/bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin:/tools" \
        "$source_root" "$source_root" "$source_root" "$build_root" \
        "$build_root/lib/config.h" "$root/$name" "$source_root/tests/rmdir/$name.sh"
    if [[ -n $run_as ]]; then
        timeout 120s runuser -u "$run_as" -- /bin/bash -c "$test_command" \
            >"$root/$name.log" 2>&1 || status=$?
    else
        timeout 120s /bin/bash -c "$test_command" \
            >"$root/$name.log" 2>&1 || status=$?
    fi
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)) ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/rmdir/$name.sh"; sed -n '1,300p' "$root/$name.log" ;;
    esac
done
echo "GNU rmdir original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
