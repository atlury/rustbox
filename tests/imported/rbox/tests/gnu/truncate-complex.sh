#!/usr/bin/env bash
# Filesystem-aware deterministic and seeded GNU Coreutils 9.11 truncate suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/truncate
iterations=${RBOX_GNU_TRUNCATE_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-truncate.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/truncate"
common_path="$root/gnu-bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"

reset_fixture()
{
    rm -rf "$root/gnu" "$root/rbox"
    mkdir "$root/gnu" "$root/rbox"
    local directory
    for directory in "$root/gnu" "$root/rbox"; do
        printf 1234567890123 >"$directory/file"
        : >"$directory/empty"
        printf 1234567 >"$directory/ref"
        mkdir "$directory/dir"
        printf nested >"$directory/dir/nested"
        ln -s file "$directory/link"
        ln -s dangling-target "$directory/dangling"
        mkfifo "$directory/fifo"
    done
}

snapshot()
{
    local directory=$1 output=$2
    (cd "$directory" && find . -mindepth 1 -print0 | sort -z) >"$output.paths"
    (
        cd "$directory"
        while IFS= read -r -d '' path; do
            printf '%q|' "${path#./}"
            stat --printf='%F|%s|%a|' -- "$path"
            if [[ -L $path ]]; then
                readlink -- "$path"
            else
                printf '\n'
            fi
            if [[ -f $path && ! -L $path ]]; then
                size=$(stat --printf='%s' -- "$path")
                if ((size <= 1048576)); then
                    sha256sum -- "$path"
                fi
            fi
        done <"$output.paths"
    ) >"$output"
    rm -f "$output.paths"
}

pass=0
fail=0
case_number=0
run_case()
{
    local environment=$1
    shift
    case_number=$((case_number + 1))
    reset_fixture
    set +e
    (
        cd "$root/gnu"
        if [[ $environment == posix ]]; then
            timeout 5 env -i HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0 \
                POSIXLY_CORRECT=1 truncate "$@"
        else
            timeout 5 env -i HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0 \
                truncate "$@"
        fi
    ) >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    local gstatus=$?
    (
        cd "$root/rbox"
        if [[ $environment == posix ]]; then
            timeout 5 env -i HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0 \
                POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=truncate \
                "$rbox" truncate "$@"
        else
            timeout 5 env -i HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0 \
                _RBOX_TEST_NATIVE_COREUTILS=truncate "$rbox" truncate "$@"
        fi
    ) >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    local rstatus=$?
    set -e
    snapshot "$root/gnu" "$root/gnu.state"
    snapshot "$root/rbox" "$root/rbox.state"

    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stdout" "$root/rbox.stdout" \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr" \
        && cmp -s "$root/gnu.state" "$root/rbox.state"; then
        pass=$((pass + 1))
        return
    fi

    echo "FAIL truncate case=$case_number env=$environment argv=$(printf ' %q' "$@")"
    echo "status GNU=$gstatus Rbox=$rstatus"
    diff -u "$root/gnu.stdout" "$root/rbox.stdout" || true
    diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
    diff -u "$root/gnu.state" "$root/rbox.state" || true
    fail=$((fail + 1))
}

# GNU getopt_long, validation, and standard-option behavior.
run_case default
run_case default --help
run_case default --version
run_case default --help=x
run_case default --version=x
run_case default --unknown
run_case default -x
run_case default -s
run_case default -r
run_case default --size
run_case default --reference
run_case default --size=0
run_case default file
run_case default --io-blocks --reference=ref file
run_case default --size=0 --reference=ref file
run_case default --no-c --siz=3 file
run_case default --io --size=1 file
run_case default file --size=3
run_case posix file --size=3
run_case default --size=3 -- -dash
run_case default -cos3 file
run_case default -crref -s+2 file

# Signed parsing, modifiers, suffixes, whitespace, overflow, and diagnostics.
run_case default -s 0 file
run_case default -s 5 file
run_case default -s +5 file
run_case default -s -5 file
run_case default -s '<8' file
run_case default -s '>20' file
run_case default -s /8 file
run_case default -s %8 file
run_case default --size=' > 20' file
run_case default --size=' + 5' file
run_case default --size='> -1' file
run_case default --size='>+1' file
run_case default --size='+>1' file
run_case default --size=/0 file
run_case default --size=%0 file
run_case default --size=invalid file
run_case default --size=1x file
run_case default --size=999999999999999999999999 file
run_case default --size=9223372036854775807 file
run_case default --size=K file
run_case default --size=2k file
run_case default --size=2K file
run_case default --size=2KB file
run_case default --size=2KD file
run_case default --size=2KiB file
run_case default --size=2m file
run_case default --size=2M file
run_case default --size=2MB file
run_case default --size=1G empty

# Filesystem effects, references, blocks, nonregular files, and all operands.
run_case default -c -s0 absent
run_case default --no-create --size=4 file absent empty
run_case default -s0 dangling
run_case default -s4 link
run_case default -s3 a b c
run_case default -s+4 file empty
run_case default -s-99 file
run_case default -s'<5' file
run_case default -s'>20' file
run_case default -s/8 file
run_case default -s%8 file
run_case default -r ref file
run_case default --reference=ref --size=+3 file empty
run_case default -rref -s-9 file
run_case default -o -s1 file
run_case default --io-blocks --size=+1 file
run_case default -o -rref -s+1 file
run_case default -s0 dir
run_case default -s0 missing/child
run_case default -s0 fifo
run_case default -s+9223372036854775807 file
run_case default -o -s9223372036854775807 file

# Seeded random argv grammar. Sizes stay sparse and bounded; every case still
# includes invalid and conflicting forms so error precedence is exercised.
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(-c -o -co -s0 -s3 -s+2 -s-2 '-s<8' '-s>8' -s/4 -s%4 -s1K
    --no-create --io-blocks --size=0 --size=7 --size=+3 --size=-3
    '--size=<9' '--size=>9' --size=/8 --size=%8 --size=2KB --size=2KiB
    --reference=ref -rref --help --version --help=x --unknown -x --)
operands=(file empty new-a new-b ref link dangling dir fifo missing/child
    '-dash' '--size=4' 'space name' '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8
    count=$((REPLY + 1))
    for ((i=0; i<count; i++)); do
        rand_below 3
        if ((REPLY == 0)); then
            rand_below "${#operands[@]}"
            argv+=("${operands[$REPLY]}")
        else
            rand_below "${#options[@]}"
            argv+=("${options[$REPLY]}")
        fi
    done
    rand_below 2
    [[ $REPLY == 0 ]] && environment=default || environment=posix
    run_case "$environment" "${argv[@]}"
done

echo "GNU truncate complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
