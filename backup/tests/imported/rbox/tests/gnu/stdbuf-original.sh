#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete, unchanged tests/misc/stdbuf.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -f $source_root/tests/misc/stdbuf.sh && -f $build_root/lib/config.h ]] || exit 2

work=$(mktemp -d /tmp/rbox-stdbuf-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/run/src"
cp "$rbox" "$work/run/src/stdbuf"

status=0
(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=stdbuf LC_ALL=C TZ=UTC0 \
    PATH="$work/run/src:$build_root/src:$prefix/bin:/usr/bin:/bin" \
    built_programs='stdbuf env true dd uniq printf sleep mkfifo' \
    srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
    CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none \
    AWK=awk SHELL=/bin/bash timeout 180s /bin/bash \
    "$source_root/tests/misc/stdbuf.sh") >"$work/stdbuf.log" 2>&1 || status=$?

case $status in
    0) echo 'GNU stdbuf original: 1 pass, 0 prerequisite skip, 0 fail' ;;
    77)
        echo 'GNU stdbuf original: 0 pass, 1 prerequisite skip, 0 fail'
        sed -n '1,240p' "$work/stdbuf.log"
        exit 77
        ;;
    *)
        echo 'FAIL original tests/misc/stdbuf.sh'
        sed -n '1,480p' "$work/stdbuf.log"
        exit "$status"
        ;;
esac
