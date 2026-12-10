#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete original shred regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/shred && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-shred-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=shred LC_ALL=C TZ=UTC0 \
        PATH="$1/src:$prefix/bin:/usr/bin:/bin" \
        built_programs='shred cat chmod cmp dd env printf rm stat touch tr truncate timeout' \
        srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$build_root" CONFIG_HEADER="$build_root/lib/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash "${@:2}"
}
pass=0 skip=0 fail=0
runuser_path=$(command -v runuser || true)
for name in shred-exact shred-passes shred-remove shred-size; do
    mkdir -p "$work/$name/src"; cp "$rbox" "$work/$name/src/shred"; status=0
    if [[ $name == shred-remove && -n $runuser_path ]]; then
        chmod 755 "$work"
        chown -R nobody:nogroup "$work/$name"
        common_env "$work/$name" "$runuser_path" -u nobody --preserve-environment -- \
            /bin/bash -c 'cd "$1" && exec timeout 300s /bin/bash "$2"' \
            bash "$work/$name" "$source_root/tests/shred/$name.sh" \
            >"$work/$name.log" 2>&1 || status=$?
    else
        (cd "$work/$name" && common_env "$work/$name" timeout 300s \
            /bin/bash "$source_root/tests/shred/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    fi
    case $status in
        0) pass=$((pass+1));;
        77) skip=$((skip+1)); echo "SKIP original tests/shred/$name.sh"; sed -n '1,120p' "$work/$name.log";;
        *) fail=$((fail+1)); echo "FAIL original tests/shred/$name.sh"; sed -n '1,720p' "$work/$name.log";;
    esac
done
echo "GNU shred original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
