#!/usr/bin/env bash
# GNU Coreutils 9.11 sum option, formatting, operand, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_SUM_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

# The installed oracle set may omit the legacy sum frontend. Reuse the
# already-built pinned 9.11 single binary; this is test-only oracle selection
# and never enters the Rbox production artifact.
if [[ ! -x /opt/gnu/coreutils-9.11/bin/sum \
      && -x /host/root/bootstrap/sources/coreutils-9.11-single-build/src/sum ]]; then
    export RBOX_GNU_BUILD=/host/root/bootstrap/sources/coreutils-9.11-single-build/src
    export RBOX_GNU_LD_LIBRARY_PATH=/host/usr/lib/aarch64-linux-gnu:/host/lib/aarch64-linux-gnu:/host/usr/lib
fi
root=$(mktemp -d /tmp/rbox-gnu-sum.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf 'alpha\0beta\n' >"$fixture/a"
printf '0123456789abcdef%.0s' {1..97} >"$fixture/b"
: >"$fixture/empty"
printf 'stdin\0payload\n' >"$root/stdin"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    local -a environment=(RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_NATIVE=sum
        RBOX_GNU_RBOX="${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}"
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$root/stdin")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" sum "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL sum case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,260p' "$root/result"
    fi
    unset case_posix
}

run_case
run_case -
run_case a
run_case a b empty
run_case -r a
run_case -s a
run_case -rs a
run_case -sr a
run_case -rr a
run_case -ss a
run_case --sysv a
run_case --sy a
run_case -- a
run_case -- -
run_case a -s
run_case missing
run_case dir
run_case --help
run_case --version
run_case --sysv=x
run_case --unknown
run_case -x
run_case -rx
case_posix=1 run_case a -s
case_posix=1 run_case -s a

run_output_failure()
{
    case_number=$((case_number + 1))
    local gs=0 rs=0
    set +e
    LC_ALL=C /opt/gnu/coreutils-9.11/bin/sum "$@" > /dev/full 2>"$root/g.err"; gs=$?
    LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=sum \
        "${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}" sum "$@" \
        > /dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL sum output case=%d status=%d/%d argv=' "$case_number" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}
run_output_failure "$fixture/a"
run_output_failure -s "$fixture/b"
run_output_failure --help
run_output_failure --version

state=$((seed & 2147483647))
rand()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$state
}
options=(-r -s -rs -sr -rr -ss --sysv --sy --s --help --version --unknown -x --)
operands=(a b empty missing dir - '-r' '-s' '')
for ((iteration = 1; iteration <= iterations; iteration++)); do
    argv=()
    rand
    option_count=$((REPLY % 7))
    for ((n = 0; n < option_count; n++)); do
        rand
        argv+=("${options[REPLY % ${#options[@]}]}")
    done
    rand
    operand_count=$((REPLY % 4))
    for ((n = 0; n < operand_count; n++)); do
        rand
        argv+=("${operands[REPLY % ${#operands[@]}]}")
    done
    rand
    if ((REPLY % 2)); then
        for ((n = ${#argv[@]} - 1; n > 0; n--)); do
            rand
            other=$((REPLY % (n + 1)))
            temporary=${argv[n]}
            argv[n]=${argv[other]}
            argv[other]=$temporary
        done
    fi
    ((iteration % 2 == 0)) && case_posix=1
    run_case "${argv[@]}"
done

echo "GNU sum complex: $pass pass, $fail fail (seed=$seed, random=$iterations)"
((fail == 0))
