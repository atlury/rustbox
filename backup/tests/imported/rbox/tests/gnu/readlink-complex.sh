#!/bin/bash
# Parser-, suffix-, symlink-graph-, and output-aware GNU readlink suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "readlink-complex: chroot required (or set RBOX_GNU_ALLOW_HOST=1)" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/readlink
iterations=${RBOX_GNU_READLINK_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260825}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-readlink.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
work=$root/work
mkdir -p "$work/a/b" "$work/empty" "$root/gnu-bin"
printf data >"$work/a/file"
ln -s a/b "$work/to-b"
ln -s ../file "$work/a/b/up-file"
ln -s missing "$work/broken"
ln -s loop-b "$work/loop-a"
ln -s loop-a "$work/loop-b"
ln -s / "$work/root-link"
ln -s a/file "$work/file-link"
printf -v long_target '%*s' 900 ''
long_target=${long_target// /x}
ln -s "$long_target" "$work/long-link"
odd_link=$'odd-\xfe-link'
odd_target=$'target-\xff\nline'
ln -s "$odd_target" "$work/$odd_link"
ln -s "$gnu" "$root/gnu-bin/readlink"
previous=chain-final
printf final >"$work/$previous"
for ((number=39; number>=0; number--)); do
    ln -s "$previous" "$work/chain-$number"
    previous=chain-$number
done
common_path="$root/gnu-bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
pass=0 fail=0 cases=0

run_case() {
    local environment=$1; shift
    cases=$((cases + 1))
    set +e
    (cd "$work" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
        ${environment:+POSIXLY_CORRECT=1} readlink "$@") >"$root/gnu.out" 2>"$root/gnu.err"
    gstatus=$?
    (cd "$work" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=readlink ${environment:+POSIXLY_CORRECT=1} \
        "$rbox" readlink "$@") >"$root/rbox.out" 2>"$root/rbox.err"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL readlink case=%d posix=%s argv=' "$cases" "$environment"; printf ' %q' "$@"; printf '\n'
        echo "status GNU=$gstatus Rbox=$rstatus"; diff -u "$root/gnu.out" "$root/rbox.out" || true; diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
}

run_output_failure() {
    local environment=$1; shift
    cases=$((cases + 1)); set +e
    (cd "$work" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 ${environment:+POSIXLY_CORRECT=1} readlink "$@" >/dev/full) 2>"$root/gnu.err"; gstatus=$?
    (cd "$work" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=readlink ${environment:+POSIXLY_CORRECT=1} "$rbox" readlink "$@" >/dev/full) 2>"$root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then pass=$((pass + 1));
    else fail=$((fail + 1)); echo "FAIL readlink stdout-full case=$cases GNU=$gstatus Rbox=$rstatus argv=$(printf ' %q' "$@")"; diff -u "$root/gnu.err" "$root/rbox.err" || true; fi
}

# Complete getopt grammar, canonical abbreviation diagnostics, permutation,
# POSIX stopping, delimiter precedence, and write failures.
run_case ''
run_case '' --help
run_case '' --version
run_case '' --can file-link
run_case '' --canonicalize-e file-link
run_case '' --canonicalize-m broken/x
run_case '' --canonicalize=x file-link
run_case '' --can=x file-link
run_case '' --no-newline=x file-link
run_case '' -fem file-link
run_case '' -n file-link
run_case '' -z file-link
run_case '' -nz file-link
run_case '' -zn file-link
run_case '' -n file-link to-b
run_case '' -z file-link to-b
run_case '' file-link -m broken/x
run_case 1 file-link -m broken/x
run_case '' -- file-link
run_case '' -x file-link
run_case '' -
run_output_failure '' --help
run_output_failure '' --version
run_output_failure '' file-link

# Raw link values and the canonicalize.c suffix/extra-buffer state machine.
run_case '' file-link
run_case '' broken
run_case '' long-link
run_case '' "$odd_link"
run_case '' -v broken
run_case 1 broken
run_case '' -f . ./ a//b a/b/.. a/file/ a/file/. a/file/..
run_case '' -e . ./ a//b a/b/.. a/file/ a/file/. a/file/..
run_case '' -m . ./ missing missing/ missing/. missing/.. a/file/ a/file/..
run_case '' -f to-b to-b/ to-b/. to-b/.. to-b/up-file
run_case '' -e to-b to-b/ to-b/. to-b/.. to-b/up-file
run_case '' -m broken broken/ broken/. broken/.. broken/x
run_case '' -m "$odd_target" "$odd_target/child"
run_case '' -f root-link root-link/ root-link/. root-link/..
run_case '' -f chain-0
run_case '' -e chain-0
run_case '' -f loop-a
run_case '' -m loop-a
run_case '' -f '' / // ///
run_case '' -q broken no-such
run_case '' -v broken no-such

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-f -e -m -n -q -s -v -z -fn -mz -qv --canonicalize --canonicalize-existing
    --canonicalize-missing --no-newline --quiet --silent --verbose --zero --help
    --version --can=x --unknown --)
operands=(file-link to-b to-b/ to-b/. to-b/.. to-b/up-file broken broken/
    broken/. broken/.. loop-a chain-0 a/file a/file/ a/file/. a/file/.. missing
    missing/ missing/. missing/.. / // '' -dash $'line\nname')
for ((iteration=0; iteration<iterations; iteration++)); do
    argv=(); rand_below 7; count=$((REPLY + 1))
    for ((part=0; part<count; part++)); do
        rand_below 3
        if ((REPLY == 0)); then rand_below "${#options[@]}"; argv+=("${options[$REPLY]}");
        else rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); fi
    done
    rand_below 2; if ((REPLY)); then environment=1; else environment=''; fi
    run_case "$environment" "${argv[@]}"
done

echo "readlink complex/fuzz: $pass/$cases passed (seed=$seed, random=$iterations)"
((fail == 0))
