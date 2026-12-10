#!/usr/bin/env bash
# Differential state and option tests for GNU Coreutils 9.11 true/false.
# Copyright (C) 2003-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
in_chroot=0
[[ -f /etc/apk/repositories ]] && in_chroot=1
if (( ! in_chroot )) && [[ ${RBOX_GNU_ALLOW_HOST:-0} != 1 ]]; then
    echo "boolean-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
fi
if (( in_chroot )); then
    default_runner=/src/scripts/test-gnu-coreutils.sh
    default_rbox=/src/target/release/rbox
    default_manifest=/src/tests/gnu/coreutils-9.11.tsv
else
    default_runner=$repo_root/scripts/test-gnu-coreutils.sh
    default_rbox=$repo_root/target/release/rbox
    default_manifest=$repo_root/tests/gnu/coreutils-9.11.tsv
fi
runner=${RBOX_GNU_RUNNER:-$default_runner}
rbox=${RBOX_GNU_RBOX:-$default_rbox}
manifest=${RBOX_GNU_MANIFEST:-$default_manifest}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_BOOLEAN_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-boolean.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
[[ $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

pass=0
fail=0
case_number=0

run_case()
{
    local command=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-0} \
        RBOX_GNU_RBOX=$rbox RBOX_GNU_MANIFEST=$manifest \
        "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL %s case=%d argv=' "$command" "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,100p' "$root/result"
    fi
}

# GNU recognizes --help and --version only when they are the sole argument;
# every other string and every multi-argument form is ignored.
for command in true false; do
    run_case "$command"
    run_case "$command" --help
    run_case "$command" --version
    run_case "$command" --hel
    run_case "$command" --help=x
    run_case "$command" --unknown
    run_case "$command" ignored
    run_case "$command" --help ignored
    run_case "$command" ignored --version
    run_case "$command" -- --help

    # Arguments are ignored byte-for-byte unless they are the exact sole GNU
    # long option. Exercise non-UTF-8 and kernel-scale operand handling.
    run_case "$command" $'\xff'
    run_case "$command" $'\xff' --help
    printf -v large_argument '%65536s' ''
    large_argument=${large_argument// /x}
    run_case "$command" "$large_argument"
    many_arguments=()
    for ((index=0; index<2048; index++)); do
        many_arguments+=("ignored-$index")
    done
    run_case "$command" "${many_arguments[@]}"
done

# Port of the write-failure topology from upstream tests/misc/false-status.sh,
# strengthened to compare the diagnostic bytes as well as the exit status.
mkdir "$root/gnu-bin"
for command in true false; do
    ln -s "$gnu_prefix/bin/$command" "$root/gnu-bin/$command"
    for option in --help --version; do
        env -i PATH="$root/gnu-bin" LC_ALL=C "$command" "$option" \
            > /dev/full 2>"$root/gnu.stderr"
        gnu_status=$?
        env -i LC_ALL=C "$rbox" "$command" "$option" \
            > /dev/full 2>"$root/rbox.stderr"
        rbox_status=$?
        if [[ $gnu_status == "$rbox_status" ]] \
            && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1))
            printf 'FAIL %s %s /dev/full status GNU=%s Rbox=%s\n' \
                "$command" "$option" "$gnu_status" "$rbox_status"
            diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fi
    done
done

# A closed stdout is distinct from /dev/full: ordinary invocations perform no
# write, while the two GNU options must take the close_stdout error path.
for command in true false; do
    for option in --help --version; do
        env -i PATH="$root/gnu-bin" LC_ALL=C "$command" "$option" \
            1>&- 2>"$root/gnu.stderr"
        gnu_status=$?
        env -i LC_ALL=C "$rbox" "$command" "$option" \
            1>&- 2>"$root/rbox.stderr"
        rbox_status=$?
        if [[ $gnu_status == "$rbox_status" ]] \
            && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1))
            printf 'FAIL %s %s closed-stdout status GNU=%s Rbox=%s\n' \
                "$command" "$option" "$gnu_status" "$rbox_status"
            diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fi
    done

    env -i PATH="$root/gnu-bin" LC_ALL=C "$command" 1>&- 2>"$root/gnu.stderr"
    gnu_status=$?
    env -i LC_ALL=C "$rbox" "$command" 1>&- 2>"$root/rbox.stderr"
    rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL %s closed-stdout/no-output status GNU=%s Rbox=%s\n' \
            "$command" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
    fi
done

# Replayable weird-argv coverage for both compile-time modes of the shared
# true.c main, retaining empty strings, duplicates and conflicting options.
state=$((seed & 2147483647))
rand() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$state; }
pool=(--help --version --hel --vers --he --ver --help=x --version=x
    --unknown ---help -x -xy - '' ignored --)
for command in true false; do
    for ((iteration=1; iteration<=iterations; iteration++)); do
        argv=()
        rand; count=$((REPLY % 17))
        for ((index=0; index<count; index++)); do
            rand; argv+=("${pool[REPLY % ${#pool[@]}]}")
        done
        run_case "$command" "${argv[@]}"
    done
done

printf 'true/false complex: %d/%d passed\n' "$pass" "$((pass + fail))"
((fail == 0))
