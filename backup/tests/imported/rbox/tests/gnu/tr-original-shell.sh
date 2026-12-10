#!/bin/bash
# Run GNU Coreutils 9.11's unchanged tests/tr/tr-case-class.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

rbox=${RBOX_GNU_RBOX:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[[ -f $config_header ]] || config_header=/host/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
[[ -x $rbox && -f $source_root/tests/tr/tr-case-class.sh && -f $config_header ]] || exit 2

work=$(mktemp -d /tmp/rbox-tr-original-shell.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/build/src" "$work/run"
ln -s "$rbox" "$work/build/src/tr"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=tr LC_ALL=C TZ=UTC0 \
    PATH="$work/build/src:$build_root/src:/opt/gnu/coreutils-9.11/bin:/host/usr/bin:/host/bin:/usr/bin:/bin" \
    built_programs=tr srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" CC=false CFLAGS= LDFLAGS= \
    timeout 300s /bin/bash "$source_root/tests/tr/tr-case-class.sh")

echo "GNU tr original shell: 1 pass, 0 prerequisite skip, 0 fail"
