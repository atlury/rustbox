#!/usr/bin/env bash
# Run GNU Coreutils 9.11's unchanged misc/arch.sh against shared Rbox arch/uname.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

if [[ ! -f /etc/apk/repositories && ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "arch-original: chroot required (or explicitly set RBOX_GNU_ALLOW_HOST=1 for this stateless test)" >&2
    exit 2
fi
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[[ -f $config_header ]] || config_header=/host/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
[[ -x $rbox && -f $source_root/tests/misc/arch.sh && -f $config_header ]] || exit 2

work=$(mktemp -d /tmp/rbox-arch-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/src" "$work/run"
ln -s "$rbox" "$work/src/arch"
ln -s "$rbox" "$work/src/uname"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=arch LC_ALL=C TZ=UTC0 \
    PATH="$work/src:$build_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/usr/bin:/bin" \
    built_programs='arch uname' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work" \
    CONFIG_HEADER="$config_header" CC=false CFLAGS= LDFLAGS= SHELL=/bin/sh \
    timeout 300s /bin/sh "$source_root/tests/misc/arch.sh")

echo "GNU arch original: 1 pass, 0 prerequisite skip, 0 fail"
