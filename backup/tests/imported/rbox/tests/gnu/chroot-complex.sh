#!/usr/bin/env bash
# GNU Coreutils 9.11 chroot parser, credentials, exec-status, and fuzz suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chroot
iterations=${RBOX_GNU_CHROOT_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-chroot.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir" "$fixture/empty"
ln -s / "$fixture/isroot"
touch "$fixture/file"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_FIXTURE="$fixture" "$runner" chroot "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL chroot case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Non-permuting getopt, abbreviations, values, root checks, credentials,
# command boundaries, and all documented exit statuses.
run_case
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case --- / /bin/true
run_case -x / /bin/true
run_case --groups
run_case --userspec
run_case --skip-chdir=x / /bin/true
run_case --g=0 / /bin/true
run_case --gr=0 / /bin/true
run_case --u=0:0 / /bin/true
run_case --us=0:0 / /bin/true
run_case --s / /bin/true
run_case --sk / /bin/true
run_case --groups 0 / /bin/true
run_case --userspec 0:0 / /bin/true
run_case --groups=0 --groups= / /bin/true
run_case --userspec=1:1 --userspec=0:0 / /bin/true
run_case --skip-chdir dir /bin/true
run_case --skip-chdir file /bin/true
run_case --skip-chdir / /bin/true
run_case --skip-chdir /. /bin/true
run_case --skip-chdir /../ /bin/true
run_case --skip-chdir isroot /bin/true
run_case dir
run_case dir missing
run_case empty /bin/true
run_case missing /bin/true
run_case file /bin/true
run_case / missing-command
run_case / /tmp
run_case / /bin/true
run_case / /bin/false
run_case / /bin/sh -c 'exit 2'
run_case / /bin/sh -c 'printf ok'
run_case / /bin/sh -c 'printf "%s|%s" "$1" "$2"' sh 'space name' '--help'
run_case / --help
run_case / --version
run_case dir --help
run_case -- / /bin/true
run_case -- dir missing
run_case --groups= / /bin/true
run_case --groups=0 / /bin/true
run_case --groups=+0 / /bin/true
run_case --groups=' 0' / /bin/true
run_case --groups=0,1 / /bin/true
run_case --groups=',0,,1,' / /bin/true
run_case --groups=bad / /bin/true
run_case --groups=0trail / /bin/true
run_case --groups=, / /bin/true
run_case --groups=' ' / /bin/true
run_case --userspec= / /bin/true
run_case --userspec=: / /bin/true
run_case --userspec=:0 / /bin/true
run_case --userspec=0:0 / /bin/true
run_case --userspec=+0:+0 / /bin/true
run_case --userspec=1:1 / /bin/true
run_case --userspec=0: / /bin/true
run_case --userspec=1234:+5678 --groups='+8765,4321' / /bin/true
run_case --userspec=+12342:+5678 / /bin/true
run_case --userspec=+12342 / /bin/true
run_case --userspec=4294967295:0 / /bin/true
run_case --userspec=0:4294967295 / /bin/true
run_case --userspec=bad / /bin/true
run_case --userspec=0:bad / /bin/true
run_case --userspec=0.0 / /bin/true

# Seeded random combinations cover every flag and value form while always
# retaining a non-executable fixture root/command pair, so no shell can hang.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(--groups --groups= --groups=0 --groups=+0 --groups=0,1
    --groups=',0,,1,' --groups=bad --groups=0trail --groups=,
    --userspec --userspec= --userspec=:0 --userspec=0:0
    --userspec=+0:+0 --userspec=1:1 --userspec=0:
    --userspec=1234:+5678 --userspec=+12342 --userspec=bad
    --userspec=0:bad --userspec=0.0 --skip-chdir --g=0 --u=0:0 --s
    --help --version --help=x --version=x --unknown -x --)
roots=(dir empty missing file)
commands=(missing /bin/true --help --version '' '-dash' 'space name')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#roots[@]}"; argv+=("${roots[$REPLY]}")
    rand_below "${#commands[@]}"; argv+=("${commands[$REPLY]}")
    rand_below 3; extra_count=$REPLY
    for ((i=0; i<extra_count; i++)); do rand_below "${#commands[@]}"; argv+=("${commands[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU chroot complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
