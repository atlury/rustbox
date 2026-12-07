#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 timeout state-machine and donor-union tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_timeout=${RBOX_GNU_TIMEOUT:-/opt/gnu/coreutils-9.11/bin/timeout}
toybox=${RBOX_TOYBOX_TIMEOUT:-/root/upstream-work/toybox/toybox}
[[ -x $runner && -x $rbox && -x $gnu_timeout && -x $toybox ]] || exit 2
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
root=$(mktemp -d /tmp/rbox-timeout-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0

gnu_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=timeout \
        "$gnu_timeout" 20s "$runner" timeout "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL GNU timeout adversarial case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,240p' "$root/result"
    fi
}

# Parser scale, saturated durations, subnormal rounding, signal zero, process
# groups, caught signals, and fast child/timer races.
printf -v verbose_cluster '%*s' 4096 ''
verbose_cluster=${verbose_cluster// /v}
gnu_case "-$verbose_cluster" 0 true
gnu_case 9223372036854775808d true
gnu_case -k 9223372036854775808d 0 true
gnu_case 1e-10000 sleep .01
gnu_case -s0 -k.01 .001 sleep .1
gnu_case -f -s0 -k.01 .001 sleep .1
gnu_case -v -sTERM .01 sh -c 'trap "exit 42" TERM; while :; do sleep .002; done'
gnu_case .01 sh -c '(sleep 1; echo escaped)& wait'
gnu_case -p .01 sh -c 'trap "exit 42" TERM; while :; do sleep .002; done'
for iteration in $(seq 1 32); do
    gnu_case .05 sh -c "exit $((iteration % 4))"
done

# Toybox contributes the nonconflicting -i inactivity mode. Use generous
# timing separation, then compare status and every output byte.
donor_case()
{
    case_number=$((case_number + 1))
    set +e
    "$gnu_timeout" 20s "$toybox" timeout "$@" \
        >"$root/toybox.out" 2>"$root/toybox.err"
    toy_status=$?
    "$gnu_timeout" 20s "$rbox" timeout "$@" \
        >"$root/rbox.out" 2>"$root/rbox.err"
    rbox_status=$?
    set -e
    if [[ $toy_status == "$rbox_status" ]] \
        && cmp -s "$root/toybox.out" "$root/rbox.out" \
        && cmp -s "$root/toybox.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL Toybox timeout -i case=%d status Toybox=%d Rbox=%d argv=' \
            "$case_number" "$toy_status" "$rbox_status"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/toybox.out" "$root/rbox.out" | sed -n '1,120p' || true
        diff -u "$root/toybox.err" "$root/rbox.err" | sed -n '1,120p' || true
    fi
}

donor_case -i .15 sh -c \
    'for n in 1 2 3; do echo "$n"; sleep .04; done; sleep .25'
donor_case -i .15 sh -c \
    'dd if=/dev/zero bs=4096 count=64 2>/dev/null; sleep .25'

echo "timeout adversarial: $pass pass, $fail fail"
((fail == 0))
