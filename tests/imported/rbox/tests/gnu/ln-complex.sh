#!/usr/bin/env bash
# GNU Coreutils 9.11 ln parser, filesystem-effect, and seeded differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "ln-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_LN:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/ln}
iterations=${RBOX_GNU_LN_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-ln.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/template" "$root/results" "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/ln"
common_path="$root/gnu-bin:/usr/bin:/bin"

printf alpha >"$root/template/a"
printf beta >"$root/template/b"
: >"$root/template/empty"
mkdir -p "$root/template/dir/sub" "$root/template/dest" \
    "$root/template/other" "$root/template/empty-dir" "$root/template/numbered"
printf nested >"$root/template/dir/file"
printf occupied >"$root/template/new"
printf old-a >"$root/template/dest/a"
printf old-b >"$root/template/dest/b"
printf numbered-old >"$root/template/numbered/existing"
printf numbered-prior >"$root/template/numbered/existing.~2~"
ln "$root/template/a" "$root/template/a-hard"
ln -s a "$root/template/symlink-a"
ln -s dest "$root/template/symlink-dir"
ln -s a "$root/template/a-sym"
ln -s dest "$root/template/out-sym"
ln -s missing "$root/template/dangling"
printf numbered >"$root/template/new.~1~"
printf numbered >"$root/template/new.~9~"
printf numbered >"$root/template/new.~10~"
bad_name=$'bad-\xff'
printf raw >"$root/template/$bad_name"
printf -v long_name '%250s' ''
long_name=${long_name// /x}
printf long >"$root/template/$long_name"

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
    side=$1 directory=$2 posix=$3 stdin_file=$4 version_control=$5 simple_suffix=$6
    shift 6
    if [[ $side == gnu ]]; then
        (
            cd "$directory"
            environment=(HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0)
            [[ -n $posix ]] && environment+=(POSIXLY_CORRECT=1)
            [[ -n $version_control ]] && environment+=(VERSION_CONTROL="$version_control")
            [[ -n $simple_suffix ]] && environment+=(SIMPLE_BACKUP_SUFFIX="$simple_suffix")
            env -i "${environment[@]}" ln "$@"
        ) <"$stdin_file"
    else
        (
            cd "$directory"
            environment=(HOME=/tmp PATH="$common_path" LC_ALL=C TZ=UTC0
                _RBOX_TEST_NATIVE_COREUTILS=ln)
            [[ -n $posix ]] && environment+=(POSIXLY_CORRECT=1)
            [[ -n $version_control ]] && environment+=(VERSION_CONTROL="$version_control")
            [[ -n $simple_suffix ]] && environment+=(SIMPLE_BACKUP_SUFFIX="$simple_suffix")
            env -i "${environment[@]}" "$rbox" ln "$@"
        ) <"$stdin_file"
    fi
}

run_case()
{
    posix=$1 stdin_text=$2 version_control=$3 simple_suffix=$4
    shift 4
    case_number=$((case_number + 1))
    case_root="$root/case-$case_number"
    mkdir "$case_root" "$case_root/gnu" "$case_root/rbox"
    cp -a "$root/template/." "$case_root/gnu/"
    cp -a "$root/template/." "$case_root/rbox/"
    printf '%s' "$stdin_text" >"$case_root/stdin"

    set +e
    invoke_side gnu "$case_root/gnu" "$posix" "$case_root/stdin" \
        "$version_control" "$simple_suffix" "$@" \
        >"$root/results/gnu.stdout" 2>"$root/results/gnu.stderr"
    gstatus=$?
    invoke_side rbox "$case_root/rbox" "$posix" "$case_root/stdin" \
        "$version_control" "$simple_suffix" "$@" \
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
        echo "FAIL ln case=$case_number posix=${posix:-0} vc=${version_control:-unset} suffix=${simple_suffix:-unset} argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/results/gnu.stdout" "$root/results/rbox.stdout" || true
        diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
        diff -u "$root/results/gnu.tree" "$root/results/rbox.tree" || true
        diff --no-dereference -r "$case_root/gnu" "$case_root/rbox" || true
        fail=$((fail + 1))
    fi
    rm -rf "$case_root"
}

case_argv=(
    ''
    'a'
    'a new-link'
    'empty empty-link'
    'symlink-a hard-symlink'
    '-L symlink-a logical-link'
    '-P symlink-a physical-link'
    '-s missing symbolic'
    '-sr dir/file dest/relative'
    '-r a relative-without-symbolic'
    'dir directory-hard-link'
    '-d dir directory-hard-link'
    '-F dir directory-hard-link'
    'a b dest'
    '-t dest a b'
    '--target-directory=dest a b'
    '-t missing a'
    '-t new a'
    '-t missing --help'
    '-t missing --unknown'
    '-t dest -t missing a'
    '-T a direct'
    '-T a b extra'
    '-n -sf a symlink-dir'
    '-sf a symlink-dir'
    '-f a new'
    '-v a fresh'
    '-sv missing fresh'
    '-b a new'
    '--backup=simple a new'
    '--backup=numbered a new'
    '--backup=existing a new'
    '--backup=none -f a new'
    '--backup=off -f a new'
    '--backup=never a new'
    '--backup=nil a new'
    '--backup=t a new'
    '--backup=invalid --backup a new'
    '--backup=none --backup -f a new'
    '--backup=existing a numbered/existing'
    '-S.bak -b a new'
    '--suffix=.save a new'
    '-i a new'
    '-fi a new'
    '-if a new'
    '-f --interactive a new'
    '-i --force a new'
    '-f a a-hard'
    '-b a a-hard'
    '-f symlink-a symlink-a'
    '--help'
    '--he'
    '--hel'
    '--version'
    '--ver'
    '--vers'
    '--help=x'
    '--version=x'
    '--sym a abbreviated-symbolic'
    '--phys symlink-a abbreviated-physical'
    '--rel --symbolic dir/file other/abbreviated-relative'
    '--target=dest a'
    '--no'
    '--t'
    '--backup=invalid a new'
    '--suffix'
    '--target-directory'
    '--no-d'
    '--no-t'
    '--unknown'
    '-Z'
    '-- a dash-link'
    '-- -x dash-link'
    'a --help'
    'a -- new-link'
    'dir/file'
    'dir/file dest'
    'missing new-link'
    'dangling new-link'
    '-s "" empty-target'
    '-s a ""'
    'a dest/'
    '-s a dest/'
    'dir/file/'
    '-s dir/file/ dest'
    './a dest'
    '-s /tmp/absolute dest/absolute'
    '-PL symlink-a logical-last'
    '-LP symlink-a physical-last'
)

for specification in "${case_argv[@]}"; do
    # Directed tokens intentionally contain no shell metacharacters. Quotes
    # represent the empty operand and are decoded explicitly below.
    read -r -a argv <<<"$specification"
    for index in "${!argv[@]}"; do
        [[ ${argv[$index]} == '""' ]] && argv[$index]=''
    done
    stdin=
    [[ $specification == '-i a new' || $specification == '-fi a new' \
        || $specification == '-f --interactive a new' ]] && stdin=$'n\n'
    [[ $specification == '-if a new' || $specification == '-i --force a new' ]] && stdin=$'y\n'
    run_case '' "$stdin" '' '' "${argv[@]}"
done

run_case 1 '' '' '' a --help
run_case 1 '' '' '' a -- new-link
run_case '' '' simple .env a new
run_case '' '' numbered .env a new
run_case '' '' existing .env -b a new
run_case '' '' none .env -bf a new
run_case '' '' '' '' "$bad_name" dest
run_case '' '' '' '' -s "$bad_name" dest/raw-link
run_case '' '' '' '' -b "$long_name" "$long_name"

many=(a b dest)
for ((index=0; index<1024; index++)); do many+=(extra); done
run_case '' '' '' '' "${many[@]}"

for argument in --help --version; do
    case_number=$((case_number + 1))
    set +e
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 ln "$argument" \
        >/dev/full 2>"$root/results/gnu.stderr"
    gstatus=$?
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=ln \
        "$rbox" ln "$argument" >/dev/full 2>"$root/results/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/results/gnu.stderr" "$root/results/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL ln /dev/full case=$case_number argument=$argument status=$gstatus/$rstatus"
        diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
        fail=$((fail + 1))
    fi
done

# A verbose link is created before close_stdout reports /dev/full. Compare the
# error bytes and prove that both side effects survive the output failure.
mkdir "$root/full-gnu" "$root/full-rbox"
printf data >"$root/full-gnu/a"
printf data >"$root/full-rbox/a"
set +e
(cd "$root/full-gnu" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
    ln -v a link >/dev/full 2>"$root/results/full.gnu")
gstatus=$?
(cd "$root/full-rbox" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
    _RBOX_TEST_NATIVE_COREUTILS=ln "$rbox" ln -v a link \
    >/dev/full 2>"$root/results/full.rbox")
rstatus=$?
set -e
case_number=$((case_number + 1))
if [[ $gstatus == "$rstatus" && -f $root/full-gnu/link && -f $root/full-rbox/link ]] \
    && cmp -s "$root/results/full.gnu" "$root/results/full.rbox"; then
    pass=$((pass + 1))
else
    echo "FAIL ln verbose /dev/full case=$case_number status=$gstatus/$rstatus"
    diff -u "$root/results/full.gnu" "$root/results/full.rbox" || true
    fail=$((fail + 1))
fi

# GNU opens the target directory and links the basename relative to that fd.
# Verify the same state beyond the concatenated full-path PATH_MAX boundary.
long_component=$(printf 'd%.0s' {1..200})
long_target=
for ((index=0; index<20; index++)); do
    long_target=${long_target:+$long_target/}$long_component
done
long_source=$(printf 's%.0s' {1..240})
mkdir "$root/long-gnu" "$root/long-rbox"
for side in long-gnu long-rbox; do
    printf 'long path' >"$root/$side/$long_source"
    mkdir -p "$root/$side/$long_target"
done
set +e
(cd "$root/long-gnu" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
    ln "$long_source" "$long_target" \
    >"$root/results/long.gnu.out" 2>"$root/results/long.gnu.err")
gstatus=$?
(cd "$root/long-rbox" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
    _RBOX_TEST_NATIVE_COREUTILS=ln "$rbox" ln "$long_source" "$long_target" \
    >"$root/results/long.rbox.out" 2>"$root/results/long.rbox.err")
rstatus=$?
set -e
gnu_inode=$(cd "$root/long-gnu/$long_target" && stat -c %i "$long_source")
gnu_source_inode=$(stat -c %i "$root/long-gnu/$long_source")
rbox_inode=$(cd "$root/long-rbox/$long_target" && stat -c %i "$long_source")
rbox_source_inode=$(stat -c %i "$root/long-rbox/$long_source")
case_number=$((case_number + 1))
if [[ $gstatus == "$rstatus" && $gstatus == 0 \
    && $gnu_inode == "$gnu_source_inode" && $rbox_inode == "$rbox_source_inode" ]] \
    && cmp -s "$root/results/long.gnu.out" "$root/results/long.rbox.out" \
    && cmp -s "$root/results/long.gnu.err" "$root/results/long.rbox.err"; then
    pass=$((pass + 1))
else
    echo "FAIL ln descriptor-relative long path case=$case_number status=$gstatus/$rstatus"
    diff -u "$root/results/long.gnu.err" "$root/results/long.rbox.err" || true
    fail=$((fail + 1))
fi

# backupfile.c truncates an overlong backup extension at NAME_MAX. Exercise
# numbered and existing-policy fallback without exceeding PATH_MAX itself.
name_max=$(printf 'n%.0s' {1..255})
short_backup=$(printf 'n%.0s' {1..253})~
for policy in numbered existing; do
    mkdir "$root/backup-$policy-gnu" "$root/backup-$policy-rbox"
    for side in gnu rbox; do
        printf new >"$root/backup-$policy-$side/source"
        printf old >"$root/backup-$policy-$side/$name_max"
    done
    set +e
    (cd "$root/backup-$policy-gnu" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
        ln "--backup=$policy" source "$name_max" \
        >"$root/results/backup-$policy.gnu.out" \
        2>"$root/results/backup-$policy.gnu.err")
    gstatus=$?
    (cd "$root/backup-$policy-rbox" && env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=ln "$rbox" ln "--backup=$policy" source "$name_max" \
        >"$root/results/backup-$policy.rbox.out" \
        2>"$root/results/backup-$policy.rbox.err")
    rstatus=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gstatus == "$rstatus" && $gstatus == 0 \
        && $(<"$root/backup-$policy-gnu/$short_backup") == old \
        && $(<"$root/backup-$policy-rbox/$short_backup") == old \
        && $(<"$root/backup-$policy-gnu/$name_max") == new \
        && $(<"$root/backup-$policy-rbox/$name_max") == new ]] \
        && cmp -s "$root/results/backup-$policy.gnu.out" "$root/results/backup-$policy.rbox.out" \
        && cmp -s "$root/results/backup-$policy.gnu.err" "$root/results/backup-$policy.rbox.err"; then
        pass=$((pass + 1))
    else
        echo "FAIL ln NAME_MAX case=$case_number policy=$policy status=$gstatus/$rstatus"
        diff -u "$root/results/backup-$policy.gnu.err" "$root/results/backup-$policy.rbox.err" || true
        fail=$((fail + 1))
    fi
done

state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(-s -f -n -T -v -L -P -r -d -F -b -S.bak -tdest -tmissing
    --symbolic --force --no-dereference --no-target-directory --verbose
    --logical --physical --relative --directory --backup --backup=simple
    --backup=numbered --backup=existing --backup=none --suffix=.save
    --target-directory=dest --target-directory=missing --help --hel --version
    --vers --unknown -Z -- -)
operands=(a b empty a-hard symlink-a dangling dir dir/file missing new fresh
    dest symlink-dir '' '-x' 'a b' $'a\nb')
controls=('' simple numbered existing none invalid)
suffixes=('' .env .bak '~' 'a/b')
for ((iteration=0; iteration<iterations; iteration++)); do
    argv=()
    rand_below 5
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
    ((posix)) || posix=
    rand_below "${#controls[@]}"
    control=${controls[$REPLY]}
    rand_below "${#suffixes[@]}"
    suffix=${suffixes[$REPLY]}
    run_case "$posix" '' "$control" "$suffix" "${argv[@]}"
done

echo "GNU ln complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
