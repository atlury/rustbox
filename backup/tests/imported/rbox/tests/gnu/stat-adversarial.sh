#!/usr/bin/env bash
# Adversarial metadata, locale, timezone, descriptor, and stdin stat comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
root=$(mktemp -d /tmp/rbox-stat-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/deep/a/b/c"
"$gnu_prefix/bin/truncate" -s 1234567 "$fixture/large"
printf 'standard input metadata\n' >"$fixture/stdin"
printf 'odd name\n' >"$fixture/name with spaces"
ln -s large "$fixture/link"
ln -s missing "$fixture/dangling"
"$gnu_prefix/bin/touch" -d '2000-07-01 12:34:56.987654321 UTC' "$fixture/large"
chown 424242:424243 "$fixture/name with spaces"

pass=0
run_case()
{
    local label=$1 locale=$2 timezone=$3 stdin=$4 memory_limit=$5 descriptor_limit=$6
    shift 6
    local result=$root/$label.log
    if (
        ((memory_limit == 0)) || ulimit -v "$memory_limit"
        ((descriptor_limit == 0)) || ulimit -n "$descriptor_limit"
        RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=stat RBOX_GNU_FIXTURE="$fixture" \
            RBOX_GNU_SAME_CWD=1 RBOX_GNU_STDIN="$fixture/$stdin" \
            RBOX_GNU_LC_ALL="$locale" RBOX_GNU_TZ="$timezone" \
            "$runner" stat "$@"
    ) >"$result" 2>&1; then
        pass=$((pass + 1))
    else
        echo "FAIL stat adversarial $label" >&2
        sed -n '1,320p' "$result" >&2
        exit 1
    fi
}

# Owned O_PATH stdin metadata must retain fstat-like behavior for '-'.
run_case stdin C UTC0 stdin 32768 16 --cached=never -c '%F|%s|%i|%a|%x' -
# TZif and POSIX-rule parsing exercise both sides of a daylight transition.
run_case tzif C America/New_York stdin 32768 16 -c '%y|%Y' large
run_case posix-tz C 'NZST-12NZDT,M9.5.0,M4.1.0/3' stdin 32768 16 -c '%x|%y|%z' large
# The safe locale table covers the bootstrap image's scalar and Indian groups.
run_case locale-fr fr_FR.utf8 UTC0 stdin 32768 16 -c "%'s|%.3Y" large
run_case locale-indian en_IN.utf8 UTC0 stdin 32768 16 -c "%'s|%'i" large
# Unknown file-owned IDs must use GNU's UNKNOWN fallback without NSS pointers.
run_case unknown-ids C UTC0 stdin 32768 16 -c '%u|%U|%g|%G|%N' 'name with spaces'
# Repeated parent walks and mount-list matching retain one owned cwd descriptor.
run_case mount-walk C UTC0 stdin 32768 16 -c '%m|%n' deep/a/b/c / /proc /dev/shm
# Many operands under a tight descriptor limit expose leaks and accidental O(n) fds.
operands=()
for ((number=0; number<400; number++)); do operands+=(large); done
run_case many-operands C UTC0 stdin 32768 16 -c '%s' "${operands[@]}"

echo "GNU stat adversarial: $pass pass, 0 fail"
