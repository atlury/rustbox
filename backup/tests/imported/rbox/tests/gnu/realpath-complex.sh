#!/bin/bash
# Path-graph and seeded GNU Coreutils 9.11 realpath differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "realpath-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/realpath
iterations=${RBOX_GNU_REALPATH_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-realpath.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/work/dir1/dir2" "$root/work/prefix" "$root/work/prefixed" "$root/gnu-bin"
touch "$root/work/dir1/f" "$root/work/dir1/dir2/f"
ln -s dir1/dir2 "$root/work/ldir2"
ln -s dir1/f "$root/work/link-file"
ln -s missing "$root/work/broken"
ln -s loop-b "$root/work/loop-a"
ln -s loop-a "$root/work/loop-b"
ln -s / "$root/work/root-link"
odd_name=$'odd-\xfe-name'
touch "$root/work/$odd_name"
printf -v long_name '%*s' 240 ''
long_name=${long_name// /x}
touch "$root/work/$long_name"
ln -s "$gnu" "$root/gnu-bin/realpath"
common_path="$root/gnu-bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"

pass=0 fail=0 case_number=0
run_case()
{
    local environment=$1
    shift
    case_number=$((case_number + 1))
    set +e
    (
        cd "$root/work"
        if [[ $environment == posix ]]; then
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD="$root/work" POSIXLY_CORRECT=1 realpath "$@"
        elif [[ $environment == badpwd ]]; then
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD=/ realpath "$@"
        else
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD="$root/work" realpath "$@"
        fi
    ) >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    gstatus=$?
    (
        cd "$root/work"
        if [[ $environment == posix ]]; then
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD="$root/work" POSIXLY_CORRECT=1 \
                _RBOX_TEST_NATIVE_COREUTILS=realpath "$rbox" realpath "$@"
        elif [[ $environment == badpwd ]]; then
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD=/ \
                _RBOX_TEST_NATIVE_COREUTILS=realpath "$rbox" realpath "$@"
        else
            env -i PATH="$common_path" LC_ALL=C TZ=UTC0 PWD="$root/work" \
                _RBOX_TEST_NATIVE_COREUTILS=realpath "$rbox" realpath "$@"
        fi
    ) >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.stdout" "$root/rbox.stdout" \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL realpath case=$case_number env=$environment argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stdout" "$root/rbox.stdout" || true
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fail=$((fail + 1))
    fi
}

run_output_failure()
{
    local environment=$1
    shift
    case_number=$((case_number + 1))
    set +e
    (
        cd "$root/work"
        env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
            ${environment:+POSIXLY_CORRECT=1} realpath "$@" >/dev/full
    ) 2>"$root/gnu.stderr"
    gstatus=$?
    (
        cd "$root/work"
        env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
            _RBOX_TEST_NATIVE_COREUTILS=realpath ${environment:+POSIXLY_CORRECT=1} \
            "$rbox" realpath "$@" >/dev/full
    ) 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL realpath stdout-full case=$case_number GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fail=$((fail + 1))
    fi
}

run_case default
run_case default --help
run_case default --version
run_case default --help=x
run_case default --version=x
run_case default --unknown
run_case default -x
run_case default --relative-to
run_case default --relative-base
run_case default --relative-to= .
run_case default --relative-base= .
run_case default --can .
run_case default --canonicalize-e .
run_case default --canonicalize-m missing/a
run_case default -Pqz .
run_case default -e dir1/f broken
run_case default -E missing-final
run_case default -m missing/a/b
run_case default -q broken
run_case default -s ldir2 ldir2/..
run_case default -L ldir2/..
run_case badpwd -L .
run_case badpwd -L ldir2/..
run_case badpwd -s ldir2/..
run_case default -P ldir2/..
run_case default -emLPqsz dir1/dir2/f
run_case default --strip ldir2
run_case default --no-symlinks ldir2
run_case default --relative-to=. dir1/dir2/f
run_case default --relative-to=dir1 dir1/dir2/f
run_case default --relative-base=dir1 dir1/dir2/f .
run_case default --relative-base=dir1 --relative-to=. dir1/dir2/f
run_case default -e --relative-to=dir1/f .
run_case default -e -E --relative-to=dir1/f .
run_case default / // ///
run_case default ''
run_case default -- -dash
run_case default . --zero
run_case posix . --zero
run_case default loop-a
run_case default -m loop-a
run_case default root-link/dev
run_case default 'space name' $'line\nname'
run_case default "$odd_name" "$long_name"
run_case default -z "$odd_name" "$long_name"
run_output_failure '' --help
run_output_failure '' --version
run_output_failure '' .

state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(-E -e -m -L -P -q -s -z -em -Pqz --canonicalize
    --canonicalize-existing --canonicalize-missing --logical --physical --quiet
    --strip --no-symlinks --zero --relative-to=. --relative-to=dir1
    --relative-base=. --relative-base=dir1 --help --version --help=x --unknown --)
operands=(. .. / // dir1 dir1/f dir1/dir2/f ldir2 ldir2/.. link-file broken
    loop-a missing missing/a prefix prefixed/1 '' '-dash' 'space name' $'line\nname')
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

echo "GNU realpath complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
