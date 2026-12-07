#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/misc/sleep.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/sleep.sh ]] || exit 2
root=$(mktemp -d /tmp/rbox-sleep-original.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/run/src"; cp "$rbox" "$root/run/src/sleep"
locale_fr=${RBOX_GNU_LOCALE_FR_UTF8:-none}
if [[ $locale_fr == auto ]]; then
    locale_fr=$(locale -a | awk 'tolower($0) == "fr_fr.utf8" { print; exit }')
    locale_fr=${locale_fr:-none}
fi
status=0
(cd "$root/run" && env _RBOX_TEST_NATIVE_COREUTILS=sleep LC_ALL=C TZ=UTC0 \
    PATH="$root/run/src:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin" \
    built_programs='sleep printf timeout getlimits' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8="$locale_fr" SHELL=/bin/bash \
    timeout 120s /bin/bash "$source_root/tests/misc/sleep.sh") \
    >"$root/sleep.log" 2>&1 || status=$?
case $status in
    0) echo "GNU sleep original: 1 pass, 0 prerequisite skip, 0 fail" ;;
    77) echo "GNU sleep original: 0 pass, 1 prerequisite skip, 0 fail" ;;
    *) echo "FAIL original tests/misc/sleep.sh"; sed -n '1,320p' "$root/sleep.log"; exit "$status" ;;
esac
