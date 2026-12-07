#!/usr/bin/env bash
# GNU Coreutils 9.11 link parser, filesystem-effect, and seeded differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "link-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_LINK:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/link}
iterations=${RBOX_GNU_LINK_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-link.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/template" "$root/results" "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/link"
common_path="$root/gnu-bin:/usr/bin:/bin"
printf alpha >"$root/template/a"
: >"$root/template/empty"
mkdir -p "$root/template/dir"
printf nested >"$root/template/dir/file"
ln -s a "$root/template/symlink-a"
ln -s missing "$root/template/dangling"
ln "$root/template/a" "$root/template/a-hard"

pass=0 fail=0 case_number=0

tree_snapshot()
{
    directory=$1
    (
        cd "$directory"
        while IFS= read -r -d '' path; do
            printf '%q|' "${path#./}"
            stat --printf '%F|%a|%s|%h|' -- "$path"
            if [[ -L $path ]]; then
                target=$(readlink -- "$path")
                printf '%q' "$target"
            fi
            printf '\n'
        done < <(find . -mindepth 1 -print0 | sort -z)
    )
}

invoke_side()
{
    side=$1 directory=$2 posix=$3
    shift 3
    if [[ $side == gnu ]]; then
        (
            cd "$directory"
            if [[ $posix == 1 ]]; then
                env -i PATH="$common_path" LC_ALL=C TZ=UTC0 POSIXLY_CORRECT=1 link "$@"
            else
                env -i PATH="$common_path" LC_ALL=C TZ=UTC0 link "$@"
            fi
        )
    else
        (
            cd "$directory"
            if [[ $posix == 1 ]]; then
                env -i PATH="$common_path" LC_ALL=C TZ=UTC0 POSIXLY_CORRECT=1 \
                    _RBOX_TEST_NATIVE_COREUTILS=link "$rbox" link "$@"
            else
                env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
                    _RBOX_TEST_NATIVE_COREUTILS=link "$rbox" link "$@"
            fi
        )
    fi
}

run_case()
{
    posix=$1
    shift
    case_number=$((case_number + 1))
    case_root="$root/case-$case_number"
    mkdir "$case_root" "$case_root/gnu" "$case_root/rbox"
    cp -a "$root/template/." "$case_root/gnu/"
    cp -a "$root/template/." "$case_root/rbox/"

    set +e
    invoke_side gnu "$case_root/gnu" "$posix" "$@" \
        >"$root/results/gnu.stdout" 2>"$root/results/gnu.stderr"
    gstatus=$?
    invoke_side rbox "$case_root/rbox" "$posix" "$@" \
        >"$root/results/rbox.stdout" 2>"$root/results/rbox.stderr"
    rstatus=$?
    set -e
    tree_snapshot "$case_root/gnu" >"$root/results/gnu.tree"
    tree_snapshot "$case_root/rbox" >"$root/results/rbox.tree"

    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/results/gnu.stdout" "$root/results/rbox.stdout" \
        && cmp -s "$root/results/gnu.stderr" "$root/results/rbox.stderr" \
        && cmp -s "$root/results/gnu.tree" "$root/results/rbox.tree" \
        && diff --no-dereference -r "$case_root/gnu" "$case_root/rbox" >/dev/null; then
        pass=$((pass + 1))
    else
        echo "FAIL link case=$case_number posix=$posix argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/results/gnu.stdout" "$root/results/rbox.stdout" || true
        diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
        diff -u "$root/results/gnu.tree" "$root/results/rbox.tree" || true
        diff --no-dereference -r "$case_root/gnu" "$case_root/rbox" || true
        fail=$((fail + 1))
    fi
    rm -rf "$case_root"
}

run_case 0
run_case 0 a
run_case 0 a new
run_case 0 empty new
run_case 0 symlink-a new
run_case 0 a-hard new
run_case 0 dir/file dir/new
run_case 0 missing new
run_case 0 dangling new
run_case 0 dir new
run_case 0 a empty
run_case 0 a dir
run_case 0 a missing/child
run_case 0 a new extra ignored
run_case 0 --help
run_case 0 --hel
run_case 0 --version
run_case 0 --vers
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --unknown
run_case 0 -x
run_case 0 -
run_case 0 -- a -x
run_case 0 a -- new
run_case 0 a new --help
run_case 1 a --help
run_case 1 a --
run_case 1 a -x
run_case 1 -- a -x
run_case 1 --help a new
run_case 0 '' new
run_case 0 a ''
run_case 0 $'a\xff' new

printf -v long_name '%4096s' ''
long_name=${long_name// /x}
run_case 0 a "$long_name"
many=(a new)
for ((index=0; index<1024; index++)); do many+=(extra); done
run_case 0 "${many[@]}"

for argument in --help --version; do
    case_number=$((case_number + 1))
    set +e
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 link "$argument" \
        >/dev/full 2>"$root/results/gnu.stderr"
    gstatus=$?
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=link \
        "$rbox" link "$argument" >/dev/full 2>"$root/results/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/results/gnu.stderr" "$root/results/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL link /dev/full case=$case_number argument=$argument status=$gstatus/$rstatus"
        diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
        fail=$((fail + 1))
    fi
done

state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(--help --hel --version --vers --help=x --version=x --unknown ---help -x -xy -- -)
operands=(a empty a-hard symlink-a dangling dir/file dir missing new new2 dir/new '' '-x' 'a b' $'a\nb')
for ((iteration=0; iteration<iterations; iteration++)); do
    argv=()
    rand_below 4
    option_count=$REPLY
    for ((index=0; index<option_count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    rand_below 5
    operand_count=$REPLY
    for ((index=0; index<operand_count; index++)); do
        rand_below "${#operands[@]}"
        argv+=("${operands[$REPLY]}")
    done
    rand_below 2
    posix=$REPLY
    run_case "$posix" "${argv[@]}"
done

echo "GNU link complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
