#!/usr/bin/env bash
# GNU Coreutils 9.11 touch option, date, mutation, and generated comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
iterations=${RBOX_GNU_TOUCH_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260904}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST_MUTATING=1
[[ -x $runner && -x $rbox && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-touch.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"
printf 'ordinary\n' >"$fixture/file"
printf 'reference\n' >"$fixture/ref"
printf 'second\n' >"$fixture/second"
mkdir "$fixture/dir"
ln -s file "$fixture/link"
ln -s nowhere "$fixture/dangling"
/opt/gnu/coreutils-9.11/bin/touch -t 200102030405.06 "$fixture/ref"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=touch \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" touch "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL touch case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,360p' "$root/result"
    fi
}

# getopt_long grammar, source conflicts, POSIX compact time and all mutation
# shapes. GNU's unchanged suite separately validates resulting nanoseconds.
run_case --help
run_case --version
run_case --no-create missing
run_case --no-dereference -d 2009-10-10 link
run_case --date=@1234567890 file
run_case --reference=ref file
run_case --time=access -d @1234567890 file
run_case --time=modify -d @1234567890 file
run_case --time=use -r ref file
run_case --tim=mtime -r ref file
run_case -a -m -t 202001020304.05 file second
run_case -cam -d '2020-02-29 12:34:56.123456789 UTC' file missing
run_case -h -r dangling link
run_case -f -c missing
run_case --no
run_case --time=
run_case --time=x file
run_case --date
run_case --reference
run_case -d
run_case -r
run_case -t
run_case -x file
run_case --unknown file
run_case --help=x
run_case --version=x
run_case -t bad file
run_case -t 202002300000 file
run_case -t 202001010000.61 file
run_case -t 202001010000.60 file
run_case -t 202001010000 -r ref file
run_case -t 202001010000 -d now file
run_case
run_case --
run_case -- -c
run_case file -c missing
RBOX_GNU_POSIXLY_CORRECT=1 run_case file -c missing
RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_POSIX2_VERSION=199209 run_case 0101000070 file

options=(-a -c -f -h -m -ac -am -cm -acf -amh -d @0 -d now -d yesterday
    -d '2001-02-03 04:05:06 UTC' -r ref -r link -t 0102030405.06
    --no-create --no-dereference --date=@1234567890 --reference=ref
    --time=access --time=atime --time=use --time=modify --time=mtime
    --tim=access --help --version --no --time= --unknown -x --)
operands=(file second missing dir link dangling -)
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}

for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; option_count=$REPLY
    for ((index=0; index<option_count; index++)); do
        rand_below "${#options[@]}"
        option=${options[$REPLY]}
        # Entries containing one embedded space represent a required option
        # argument and are split deliberately into two argv elements.
        if [[ $option == '-d '* || $option == '-r '* || $option == '-t '* ]]; then
            argv+=("${option%% *}" "${option#* }")
        else
            argv+=("$option")
        fi
    done
    rand_below 4; operand_count=$REPLY
    for ((index=0; index<operand_count; index++)); do
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    done
    run_case "${argv[@]}"
done

printf 'GNU touch complex: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
