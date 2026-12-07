#!/usr/bin/env bash
# GNU Coreutils 9.11 link/unlink parser, syscall, and seeded argv differentials.
# Copyright (C) 2001-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "link-unlink-complex: chroot required" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_LINK_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
root=$(mktemp -d /tmp/rbox-gnu-link-unlink.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture="$root/fixture"
mkdir -p "$fixture/dir"
printf alpha >"$fixture/a"
: >"$fixture/empty"
printf nested >"$fixture/dir/file"
ln -s a "$fixture/symlink-a"
pass=0 fail=0 cases=0

run_case()
{
    local command=$1 posix=$2
    shift 2
    cases=$((cases + 1))
    if RBOX_GNU_POSIXLY_CORRECT=$posix RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL %s case=%d posix=%d argv=' "$command" "$cases" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,120p' "$root/result"
    fi
}

run_case link 0
run_case link 0 a
run_case link 0 a new
run_case link 0 empty new
run_case link 0 symlink-a new
run_case link 0 dir/file dir/new
run_case link 0 a empty
run_case link 0 dir new
run_case link 0 a new extra
run_case link 0 --help
run_case link 0 a --help
run_case link 0 --version
run_case link 0 --help=x
run_case link 0 --h=x
run_case link 0 -xy
run_case link 0 -- a -x
run_case link 1 a --help
run_case link 1 a --
run_case link 1 a -x

run_case unlink 0
run_case unlink 0 a
run_case unlink 0 empty
run_case unlink 0 symlink-a
run_case unlink 0 dir/file
run_case unlink 0 dir
run_case unlink 0 missing
run_case unlink 0 a extra
run_case unlink 0 --help
run_case unlink 0 a --help
run_case unlink 0 --version
run_case unlink 0 --help=x
run_case unlink 0 --h=x
run_case unlink 0 -xy
run_case unlink 0 -- -x
run_case unlink 1 a --help
run_case unlink 1 a --
run_case unlink 1 a -x

# Prove the native effect is a hard link, not merely equal file content.
mkdir "$root/native"
printf payload >"$root/native/source"
"$rbox" link "$root/native/source" "$root/native/destination"
cases=$((cases + 1))
if [[ "$root/native/source" -ef "$root/native/destination" ]]; then
    pass=$((pass + 1))
else
    fail=$((fail + 1))
    echo "FAIL link did not create identical inode entries"
fi

mkdir "$root/gnu-bin"
ln -s "$gnu_prefix/bin/link" "$root/gnu-bin/link"
ln -s "$gnu_prefix/bin/unlink" "$root/gnu-bin/unlink"
for command in link unlink; do
    for argument in --help --version; do
        set +e
        env -i PATH="$root/gnu-bin" LC_ALL=C "$command" "$argument" > /dev/full 2>"$root/gnu.err"
        gnu_status=$?
        env -i LC_ALL=C "$rbox" "$command" "$argument" > /dev/full 2>"$root/rbox.err"
        rbox_status=$?
        set -e
        cases=$((cases + 1))
        if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1))
            printf 'FAIL %s %s /dev/full status GNU=%s Rbox=%s\n' \
                "$command" "$argument" "$gnu_status" "$rbox_status"
            diff -u "$root/gnu.err" "$root/rbox.err" || true
        fi
    done
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
shuffle()
{
    local index swap value
    for ((index = ${#argv[@]} - 1; index > 0; index--)); do
        rand_below $((index + 1))
        swap=$REPLY
        value=${argv[$index]}
        argv[$index]=${argv[$swap]}
        argv[$swap]=$value
    done
}
options=(--help --version --hel --vers --help=x --version=x --h=x --v=x
    --unknown ---help -x -xy -- -)
link_operands=(a empty symlink-a dir/file missing new new2 dir/new '' '-x'
    'a b' $'a\nb')
unlink_operands=(a empty symlink-a dir dir/file missing '' '-x' 'a b' $'a\nb')
for command in link unlink; do
    if [[ $command == link ]]; then
        operands=("${link_operands[@]}")
        maximum_operands=5
    else
        operands=("${unlink_operands[@]}")
        maximum_operands=4
    fi
    for ((round = 0; round < iterations; round++)); do
        argv=()
        rand_below 4
        count=$REPLY
        for ((index = 0; index < count; index++)); do
            rand_below "${#options[@]}"
            argv+=("${options[$REPLY]}")
        done
        rand_below "$maximum_operands"
        count=$REPLY
        for ((index = 0; index < count; index++)); do
            rand_below "${#operands[@]}"
            argv+=("${operands[$REPLY]}")
        done
        rand_below 2
        if ((REPLY)); then
            shuffle
        fi
        rand_below 2
        run_case "$command" "$REPLY" "${argv[@]}"
    done
done

printf 'link/unlink complex/fuzz: %d/%d passed (seed=%d, random=%d each)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
