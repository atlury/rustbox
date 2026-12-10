#!/usr/bin/env bash
# GNU Coreutils 9.11 digest streaming, allocation, and descriptor regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
megabytes=${RBOX_GNU_DIGEST_MEGABYTES:-64}
records=${RBOX_GNU_DIGEST_RECORDS:-200000}
[[ -x $rbox && $megabytes =~ ^[0-9]+$ && $records =~ ^[0-9]+$ \
    && $megabytes -ge 1 && $megabytes -le 256 \
    && $records -ge 1000 && $records -le 400000 ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-digest-adversarial.XXXXXX) || exit 2
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
pass=0

dd if=/dev/zero of="$root/stream" bs=1048576 count="$megabytes" status=none
: >"$root/empty"

for command in md5sum sha1sum sha224sum sha256sum sha384sum sha512sum; do
    (cd "$root" && ulimit -v 24576; "$gnu_prefix/$command" stream) >"$root/$command.gnu"
    (cd "$root" && ulimit -v 24576; "$rbox" "$command" stream) >"$root/$command.rbox"
    cmp "$root/$command.gnu" "$root/$command.rbox"
    pass=$((pass + 1))
done

(cd "$root" && "$gnu_prefix/sha512sum" empty) >"$root/one-record"
awk -v records="$records" 'NR == 1 { for (i = 0; i < records; i++) print }' \
    "$root/one-record" >"$root/large-list"
gstatus=0 rstatus=0
(cd "$root" && ulimit -v 24576; "$gnu_prefix/sha512sum" -c --quiet large-list) \
    >"$root/check.gnu.out" 2>"$root/check.gnu.err" || gstatus=$?
(cd "$root" && ulimit -v 24576; "$rbox" sha512sum -c --quiet large-list) \
    >"$root/check.rbox.out" 2>"$root/check.rbox.err" || rstatus=$?
[[ $gstatus == "$rstatus" ]]
cmp "$root/check.gnu.out" "$root/check.rbox.out"
cmp "$root/check.gnu.err" "$root/check.rbox.err"
pass=$((pass + 1))

arguments=()
for ((index = 0; index < 10000; index++)); do arguments+=(empty); done
(cd "$root" && ulimit -n 16; "$gnu_prefix/md5sum" "${arguments[@]}" >/dev/null)
(cd "$root" && ulimit -n 16; "$rbox" md5sum "${arguments[@]}" >/dev/null)
pass=$((pass + 1))

echo "GNU digest sums adversarial: $pass/8 pass (${megabytes}MiB stream, $records records, nofile=16)"
