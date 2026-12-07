#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 truncate comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/truncate
[[ -x $rbox && -x $gnu ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-truncate-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM

reset_fixture()
{
    rm -rf "$root/gnu" "$root/rbox"
    mkdir "$root/gnu" "$root/rbox"
    local directory
    for directory in "$root/gnu" "$root/rbox"; do
        printf 1234567890123 >"$directory/file"
        : >"$directory/empty"
        printf 1234567 >"$directory/ref"
        printf dash >"$directory/-dash"
        printf space >"$directory/space name"
        printf newline >"$directory/"$'line\nname'
        mkdir "$directory/dir"
        ln -s file "$directory/link"
        ln -s absent-target "$directory/dangling"
        mkfifo "$directory/fifo"
    done
}

snapshot()
{
    local directory=$1
    (
        cd "$directory"
        find . -mindepth 1 -print0 | sort -z | while IFS= read -r -d '' path; do
            printf '%q|' "${path#./}"
            stat --printf='%F|%s|%a|' -- "$path"
            if [[ -L $path ]]; then readlink -- "$path"; else printf '\n'; fi
            if [[ -f $path && ! -L $path ]]; then
                size=$(stat --printf='%s' -- "$path")
                ((size > 1048576)) || sha256sum -- "$path"
            fi
        done
    )
}

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    reset_fixture
    local gs=0 rs=0
    (cd "$root/gnu" && timeout 10 "$gnu" "$@") >"$root/go" 2>"$root/ge" || gs=$?
    (cd "$root/rbox" && timeout 10 env _RBOX_TEST_NATIVE_COREUTILS=truncate \
        "$rbox" truncate "$@") >"$root/ro" 2>"$root/re" || rs=$?
    snapshot "$root/gnu" >"$root/gs"
    snapshot "$root/rbox" >"$root/rs"
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" \
        && cmp -s "$root/ge" "$root/re" && cmp -s "$root/gs" "$root/rs"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL truncate adversarial case=%d GNU=%d Rbox=%d argv=' "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
        diff -u "$root/gs" "$root/rs" || true
    fi
}

long_cluster=-$(printf '%4096s' '' | tr ' ' c)
long_spaces=$(printf '%4096s' '')
long_digits=$(printf '%4096s' '' | tr ' ' 9)
run_case "$long_cluster" -s 4 file
run_case --size="${long_spaces}7" file
run_case --size="$long_digits" file
run_case --size=9223372036854775807 file
run_case --size=-9223372036854775808 file
run_case --size=1Q file
run_case --size=1QB file
run_case --size=1QiB file
run_case -s3 -s+4 -s%8 file
run_case -o -s1 file empty
run_case -o -rref -s+1 file
run_case -rref -s%4096 file empty
run_case -s0 dangling
run_case -s0 fifo
run_case -s0 dir
run_case -c -s0 absent missing/child
run_case -s5 -- -dash 'space name' $'line\nname'
run_case -s+9223372036854775807 file
run_case -s0 /dev/null /dev/full file

many=()
for ((index=0; index<1024; index++)); do many+=(file); done
run_case -s7 "${many[@]}"

printf 'GNU truncate adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
