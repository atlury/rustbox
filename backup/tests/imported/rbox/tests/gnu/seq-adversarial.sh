#!/usr/bin/env bash
# GNU Coreutils 9.11 seq allocation/output-amplification regressions.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

gnu_seq=${RBOX_GNU_SEQ:-/opt/gnu/coreutils-9.11/bin/seq}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
digits=${RBOX_GNU_SEQ_DIGITS:-50000}
[[ -x $gnu_seq && -x $rbox && $digits =~ ^[0-9]+$ && $digits -ge 100 && $digits -le 75000 ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-seq-adversarial.XXXXXX) || exit 2
trap 'rm -rf -- "$root"' EXIT HUP INT TERM
pass=0

run_case()
{
    local label=$1
    shift
    local gstatus=0 rstatus=0
    (exec -a seq "$gnu_seq" "$@") >"$root/$label.gnu.out" 2>"$root/$label.gnu.err" || gstatus=$?
    "$rbox" seq "$@" >"$root/$label.rbox.out" 2>"$root/$label.rbox.err" || rstatus=$?
    if [[ $gstatus != "$rstatus" ]] || ! cmp -s "$root/$label.gnu.out" "$root/$label.rbox.out" \
        || ! cmp -s "$root/$label.gnu.err" "$root/$label.rbox.err"; then
        echo "GNU seq adversarial $label: fail (GNU=$gstatus Rbox=$rstatus)" >&2
        diff -u "$root/$label.gnu.err" "$root/$label.rbox.err" || :
        exit 1
    fi
    pass=$((pass + 1))
}

nines=$(head -c "$digits" /dev/zero | tr '\0' 9)
power=1$(head -c "$digits" /dev/zero | tr '\0' 0)
run_case arbitrary-decimal "$nines" "$power"
run_case high-precision -f %.100001f 0 1 0
run_case x87-maximum -f %La 1e4000 1e4000 1e4000
run_case x87-underflow -f %La 0x1p-16494 0x1p-16494 0x1p-16494

set +e
(ulimit -v 24576; "$gnu_seq" 1 5000000 >/dev/null) 2>"$root/stream.gnu.err"
gstatus=$?
(ulimit -v 24576; "$rbox" seq 1 5000000 >/dev/null) 2>"$root/stream.rbox.err"
rstatus=$?
set -e
if [[ $gstatus != "$rstatus" ]] || ! cmp -s "$root/stream.gnu.err" "$root/stream.rbox.err"; then
    echo "GNU seq adversarial bounded stream: fail (GNU=$gstatus Rbox=$rstatus)" >&2
    exit 1
fi
pass=$((pass + 1))

echo "GNU seq adversarial: $pass/5 pass (digits=$digits, virtual-memory=24576KiB)"
