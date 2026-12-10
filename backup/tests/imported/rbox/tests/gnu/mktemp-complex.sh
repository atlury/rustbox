#!/usr/bin/env bash
# Normalization- and metadata-aware GNU Coreutils 9.11 mktemp differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "mktemp-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_MKTEMP:-$gnu_prefix/bin/mktemp}
gnu_stat=${RBOX_GNU_STAT:-$gnu_prefix/bin/stat}
iterations=${RBOX_GNU_MKTEMP_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
pass=0 fail=0 case_number=0
normalize()
{
    local root=$1 line read_status
    while true; do
        read_status=0
        IFS= read -r line || read_status=$?
        [[ $read_status != 0 && -z $line ]] && break
        line=${line//"$root"/<ROOT>}
        while [[ $line =~ [A-Za-z0-9]{3,} ]]; do
            line=${line/"${BASH_REMATCH[0]}"/@}
        done
        printf %s "$line"
        if [[ $read_status == 0 ]]; then printf '\n'; else break; fi
    done
}

normalize_root()
{
    local root=$1 line read_status
    while true; do
        read_status=0
        IFS= read -r line || read_status=$?
        [[ $read_status != 0 && -z $line ]] && break
        printf %s "${line//"$root"/<ROOT>}"
        if [[ $read_status == 0 ]]; then printf '\n'; else break; fi
    done
}

snapshot_tree()
{
    local directory=$1 output=$2 path
    (
        cd "$directory"
        shopt -s dotglob nullglob globstar
        for path in ./**; do
            [[ $path == . ]] && continue
            "$gnu_stat" -c '%F\t%a\t%s\t%n' "$path"
        done
    ) | LC_ALL=C sort | normalize "$directory" >"$output"
}

run_case()
{
    local mask=$1 environment=$2
    shift 2
    local root gs rs gnu_bin gstatus rstatus
    root=$(mktemp -d /tmp/rbox-gnu-mktemp.XXXXXX) || exit 2
    gs=$root/gnu
    rs=$root/rbox
    gnu_bin=$root/gnu-bin
    mkdir -p "$gs/tmp/nested" "$rs/tmp/nested" "$gs/alt" "$rs/alt" "$gnu_bin"
    ln -s "$gnu" "$gnu_bin/mktemp"
    case_number=$((case_number + 1))
    set +e
    (
        cd "$gs"
        umask "$mask"
        case $environment in
            posix) env POSIXLY_CORRECT=1 TMPDIR="$gs/alt" PATH="$gnu_bin:$PATH" mktemp "$@" ;;
            empty) env TMPDIR= PATH="$gnu_bin:$PATH" mktemp "$@" ;;
            unset) env -u TMPDIR PATH="$gnu_bin:$PATH" mktemp "$@" ;;
            *) env TMPDIR="$gs/alt" PATH="$gnu_bin:$PATH" mktemp "$@" ;;
        esac
    ) >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    gstatus=$?
    (
        cd "$rs"
        umask "$mask"
        case $environment in
            posix) env POSIXLY_CORRECT=1 TMPDIR="$rs/alt" "$rbox" mktemp "$@" ;;
            empty) env TMPDIR= "$rbox" mktemp "$@" ;;
            unset) env -u TMPDIR "$rbox" mktemp "$@" ;;
            *) env TMPDIR="$rs/alt" "$rbox" mktemp "$@" ;;
        esac
    ) >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    rstatus=$?
    set -e

    normalize_root "$gs" <"$root/gnu.stderr" >"$root/gnu.stderr.norm"
    normalize_root "$rs" <"$root/rbox.stderr" >"$root/rbox.stderr.norm"
    normalize_root "$gs" <"$root/gnu.stdout" >"$root/gnu.stdout.root"
    normalize_root "$rs" <"$root/rbox.stdout" >"$root/rbox.stdout.root"
    normalize "$gs" <"$root/gnu.stdout" >"$root/gnu.stdout.norm"
    normalize "$rs" <"$root/rbox.stdout" >"$root/rbox.stdout.norm"
    snapshot_tree "$gs" "$root/gnu.tree"
    snapshot_tree "$rs" "$root/rbox.tree"

    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stdout.norm" "$root/rbox.stdout.norm" \
        && [[ $(wc -c <"$root/gnu.stdout.root") == "$(wc -c <"$root/rbox.stdout.root")" ]] \
        && cmp -s "$root/gnu.stderr.norm" "$root/rbox.stderr.norm" \
        && cmp -s "$root/gnu.tree" "$root/rbox.tree"; then
        pass=$((pass + 1))
    else
        echo "FAIL mktemp case=$case_number umask=$mask env=$environment argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stdout.norm" "$root/rbox.stdout.norm" || true
        diff -u "$root/gnu.stderr.norm" "$root/rbox.stderr.norm" || true
        diff -u "$root/gnu.tree" "$root/rbox.tree" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

run_stdout_failure()
{
    local root gs rs gstatus rstatus
    root=$(mktemp -d /tmp/rbox-gnu-mktemp-full.XXXXXX) || exit 2
    gs=$root/gnu
    rs=$root/rbox
    mkdir "$gs" "$rs"
    case_number=$((case_number + 1))
    set +e
    (cd "$gs" && "$gnu" "$@" > /dev/full) 2>"$root/gnu.stderr"
    gstatus=$?
    (cd "$rs" && "$rbox" mktemp "$@" > /dev/full) 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    snapshot_tree "$gs" "$root/gnu.tree"
    snapshot_tree "$rs" "$root/rbox.tree"
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr" \
        && cmp -s "$root/gnu.tree" "$root/rbox.tree"; then
        pass=$((pass + 1))
    else
        echo "FAIL mktemp stdout-full case=$case_number argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        diff -u "$root/gnu.tree" "$root/rbox.tree" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

# Every option, abbreviation, error path, template form, and environment rule.
for args in '--help' '--version' '-V' '--help=x' '--version=x' '--unknown' '-x' \
    '--d' '--di' '--dr' '--dire' '--dry' '--q' '--s' '--t' '--v' \
    '--suffix' '-p' 'oneXXX twoXXX' 'abc' 'XX' '--suffix=.x abc' \
    '--suffix=/x abcXXX' '-t a/bXXX' '--tmpdir=/tmp /absXXX'; do
    read -r -a words <<<"$args"
    run_case 022 default "${words[@]}"
done

# filenamecat-lgpl.c root/trailing-separator and last-component transitions.
run_case 022 default --tmpdir=tmp/// joined.XXXX
run_case 022 default --tmpdir=// -u root.XXXX
run_stdout_failure --help
run_stdout_failure --version
run_stdout_failure file.XXXX
run_stdout_failure -d dir.XXXX
run_stdout_failure -q quiet.XXXX
run_stdout_failure -dq quiet-dir.XXXX

for mask in 000 002 022 027 077 777; do
    run_case "$mask" default
    run_case "$mask" default file.XXXXXX
    run_case "$mask" default -d dir.XXXXXX
    run_case "$mask" default -u dry.XXXXXX
    run_case "$mask" default --suffix=.txt suffix.XXXX
    run_case "$mask" default implied.XXXX.log
    run_case "$mask" default --tmpdir tmp/nested/name.XXXX
    run_case "$mask" default --tmpdir=tmp tmp/nested.XXXX
    run_case "$mask" default -p tmp p.XXXX
    run_case "$mask" default -t t.XXXX
    run_case "$mask" empty -t empty.XXXX
    run_case "$mask" unset --tmpdir unset.XXXX
    run_case "$mask" posix operand.XXXX --directory
    run_case "$mask" default operand.XXXX --directory
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-d -u -q -t -dq -du -p tmp -ptmp --directory --dry-run --quiet \
    --suffix=.x --suffix= --tmpdir --tmpdir=tmp --di --dr --q --s --t \
    --help --version -V --help=x --unknown -x --)
templates=(name.XXX name.XXXXXX name.XXX.log nested/name.XXXX XX bad '' '-d' '--suffix=.x')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$((REPLY + 1))
    for ((i=0; i<count; i++)); do
        rand_below 3
        if ((REPLY == 0)); then rand_below "${#templates[@]}"; argv+=("${templates[$REPLY]}")
        else rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); fi
    done
    rand_below 8; mask=$(printf '%03o' "$REPLY")
    rand_below 4; case $REPLY in 0) environment=default;; 1) environment=empty;; 2) environment=unset;; *) environment=posix;; esac
    run_case "$mask" "$environment" "${argv[@]}"
done

echo "GNU mktemp complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
