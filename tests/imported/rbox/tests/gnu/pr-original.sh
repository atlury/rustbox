#!/usr/bin/env bash
# Run the complete pinned Coreutils 9.11 pr Perl corpus against native Rust Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "pr-original: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
root=$(mktemp -d /tmp/rbox-pr-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/bin"
ln -s /src/target/release/rbox "$root/bin/pr"
cd "$root"
PATH="$root/bin:/usr/bin:/bin" \
_RBOX_TEST_NATIVE_COREUTILS=pr \
PERL5LIB=/opt/src/coreutils-9.11/tests \
abs_srcdir=/opt/src/coreutils-9.11 \
srcdir=/opt/src/coreutils-9.11 \
built_programs=pr \
perl -MCuSkip -MCoreutils /opt/src/coreutils-9.11/tests/pr/pr-tests.pl
echo "pr original: complete pr-tests.pl corpus passed"
