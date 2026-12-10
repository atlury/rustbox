#!/bin/bash
# Run GNU Coreutils 9.11's complete, unchanged tests/stat corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
perl=${RBOX_GNU_PERL:-perl}
perl_lib=${RBOX_GNU_PERL5LIB:-}
config_header=${RBOX_GNU_CONFIG_HEADER:-$build_root/lib/config.h}
[[ -x $rbox && -d $source_root/tests/stat && -f $config_header ]] || exit 2
root=$(mktemp -d /tmp/rbox-stat-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/bin" "$root/build/src"
ln -s "$rbox" "$root/bin/stat"
ln -s "$rbox" "$root/build/src/stat"

common_env() {
    env _RBOX_TEST_NATIVE_COREUTILS=stat LC_ALL=C TZ=UTC0 \
        PATH="$root/bin:$root/build/src:$gnu_prefix/bin:/usr/bin:/bin" \
        built_programs='stat cat grep ls printf seq sleep test timeout touch' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$root/build" \
        CONFIG_HEADER="$config_header" LOCALE_FR_UTF8="${RBOX_GNU_LOCALE_FR_UTF8:-fr_FR.utf8}" \
        PERL="$perl" PERL5LIB="$source_root/tests${perl_lib:+:$perl_lib}" \
        LD_LIBRARY_PATH="${RBOX_GNU_LD_LIBRARY_PATH:-}" AWK=awk SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
run_shell() {
    local name=$1 status=0
    mkdir "$root/$name"
    (cd "$root/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/stat/$name.sh") >"$root/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "GNU stat original: $name prerequisite skip"; sed -n '1,180p' "$root/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/stat/$name.sh"; sed -n '1,360p' "$root/$name.log" ;;
    esac
}

run_perl() {
    local name=stat-printf status=0
    mkdir "$root/$name"
    (cd "$root/$name" && common_env timeout 180s "$perl" -w \
        -I"$source_root/tests" -MCuSkip -MCoreutils \
        -M'CuTmpdir qw(stat-printf.pl)' "$source_root/tests/stat/stat-printf.pl") \
        >"$root/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo 'GNU stat original: stat-printf prerequisite skip'; sed -n '1,180p' "$root/$name.log" ;;
        *) fail=$((fail + 1)); echo 'FAIL original tests/stat/stat-printf.pl'; sed -n '1,360p' "$root/$name.log" ;;
    esac
}

for name in stat-birthtime stat-fmt stat-hyphen stat-mount stat-nanoseconds stat-slash; do
    run_shell "$name"
done
run_perl
echo "GNU stat original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0 && skip == 0))
