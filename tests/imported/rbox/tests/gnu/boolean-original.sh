#!/bin/bash
# Run GNU Coreutils 9.11's unchanged misc/false-status.sh against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
config_header=$build_root/lib/config.h
[[ -x $rbox && -f $source_root/tests/misc/false-status.sh && -f $config_header ]] || exit 2

if [[ ! -f /etc/apk/repositories && ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    printf '%s\n' 'boolean-original: refusing host execution without RBOX_GNU_ALLOW_HOST=1' >&2
    exit 2
fi

work=$(mktemp -d /tmp/rbox-boolean-original.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/build/src" "$work/run"
ln -s "$rbox" "$work/build/src/true"
ln -s "$rbox" "$work/build/src/false"

(cd "$work/run" && env _RBOX_TEST_NATIVE_COREUTILS=true LC_ALL=C TZ=UTC0 \
    PATH="$work/build/src:$build_root/src:/opt/gnu/coreutils-9.11/bin:/host/usr/bin:/host/bin:/usr/bin:/bin" \
    built_programs='true false env' srcdir="$source_root" top_srcdir="$source_root" \
    abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
    CONFIG_HEADER="$config_header" CC=false CFLAGS= LDFLAGS= \
    timeout 300s /bin/bash "$source_root/tests/misc/false-status.sh")

echo "GNU true/false original: 1 pass, 0 prerequisite skip, 0 fail"
