#!/usr/bin/env bash
# GNU Coreutils 9.11 mv parser, rename, replacement, backup, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || { echo "mv-complex: chroot required" >&2; exit 2; }
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_mv=/opt/gnu/coreutils-9.11/bin/mv
iterations=${RBOX_GNU_MV_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-mv.XXXXXX) || exit 2
cross_root=
cleanup()
{
    rm -rf "$root"
    [[ -z $cross_root ]] || rm -rf "$cross_root"
}
trap cleanup EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/out" "$fixture/other" "$fixture/tree/sub" "$fixture/empty-dir" \
    "$fixture/numbered"
printf 'alpha\n' >"$fixture/a"
printf 'bravo\n' >"$fixture/b"
printf 'old destination\n' >"$fixture/existing"
printf 'nested\n' >"$fixture/tree/sub/item"
printf 'old numbered\n' >"$fixture/numbered/existing"
printf 'prior version\n' >"$fixture/numbered/existing.~2~"
long_component=$(printf 'd%.0s' {1..200})
long_target=
for ((i=0; i<20; i++)); do
    long_target=${long_target:+$long_target/}$long_component
done
long_source=$(printf 's%.0s' {1..240})
ln "$fixture/a" "$fixture/a-hard"
ln -s a "$fixture/a-sym"
ln -s a "$fixture/a-sym-peer"
ln -s out "$fixture/out-sym"
ln -s missing "$fixture/dangling"
touch -t 200001010000 "$fixture/a" "$fixture/a-hard"
touch -t 203001010000 "$fixture/existing"
printf 'y\n' >"$root/yes"; printf 'n\n' >"$root/no"; : >"$root/empty"

pass=0 fail=0 case_number=0
run_case() {
    local input=$1; shift; case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=mv RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        RBOX_GNU_STDIN="$root/$input" "$runner" mv "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL mv case=%d stdin=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
        fail=$((fail + 1))
    fi
}

run_case empty --help
run_case empty --version
run_case empty --he
run_case empty --ver
run_case empty --help=x
run_case empty --version=x
run_case empty --unknown
run_case empty --no
run_case empty -x
run_case empty -S
run_case empty -t
run_case empty
run_case empty a
run_case empty a b existing
run_case empty a moved
run_case empty a existing
run_case empty a out
run_case empty a b out
run_case empty -t out a b
run_case empty -tout a
run_case empty --target-directory=out a
run_case empty --target=out a
run_case empty -t missing a
run_case empty -t a b
run_case empty -t out -t other a
run_case empty -T a out
run_case empty --no-target-directory a out
run_case empty -T a
run_case empty -T a b existing
run_case empty -T -t out a
run_case empty -v a moved
run_case empty --verbose a moved
run_case empty --debug a moved
run_case empty --deb a moved
run_case empty -f a existing
run_case empty --force a existing
run_case yes -i a existing
run_case no -i a existing
run_case empty -n a existing
run_case empty --no-clobber a existing
run_case yes -fi a existing
run_case yes -if a existing
run_case no -fn a existing
run_case no -nf a existing
run_case empty -u a existing
run_case empty --update a existing
run_case empty --update=older a existing
run_case empty --update=all a existing
run_case empty --update=none a existing
run_case empty --update=none-fail a existing
run_case empty --update=old a existing
run_case empty --update=n a existing
run_case empty --update=bad a existing
run_case empty -b a existing
run_case empty --backup a existing
run_case empty --backup=simple a existing
run_case empty --backup=numbered a existing
run_case empty --backup=existing a existing
run_case empty --backup=none a existing
run_case empty --backup=bad a existing
run_case empty --backup=bad --backup a existing
run_case empty --backup=none --backup -f a existing
run_case empty --backup=existing a numbered/existing
run_case empty -bS.bak a existing
run_case empty --suffix=.save a existing
run_case empty --suffix .save a existing
run_case empty -b -n a existing
run_case empty -b --update=none a existing
run_case empty -b --update=none-fail a existing
run_case empty -b --exchange a existing
run_case empty --exchange a existing
run_case empty --exchange -v a existing
run_case empty --exchange a missing
run_case empty --exchange a out
run_case empty --no-copy a moved
run_case empty --no-copy missing moved
run_case empty --strip-trailing-slashes a/ moved
run_case empty --strip a/ moved
run_case empty a/ moved
run_case empty tree moved-tree
run_case empty tree out
run_case empty tree/sub/item out
run_case empty a-sym moved-sym
run_case empty a-sym a-sym-peer
run_case empty a-sym a
run_case empty a a-sym
run_case empty dangling moved-dangling
run_case empty a a
run_case empty a a-hard
run_case empty a-sym a-sym
run_case empty ./a out
run_case empty -- a moved
run_case empty a --verbose moved
run_case empty -Z a moved
run_case empty --context a moved
run_case empty --context=x a moved

compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_mv" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" mv "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        echo "FAIL mv /dev/full argv=$* status=$gstatus/$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}

compare_full --help
compare_full --version

mkdir "$root/full-gnu" "$root/full-rbox"
printf 'data\n' >"$root/full-gnu/a"
printf 'data\n' >"$root/full-rbox/a"
gstatus=0 rstatus=0
(cd "$root/full-gnu" && LC_ALL=C "$gnu_mv" -v a moved >/dev/full \
    2>"$root/full-verbose.gnu") || gstatus=$?
(cd "$root/full-rbox" && LC_ALL=C "$rbox" mv -v a moved >/dev/full \
    2>"$root/full-verbose.rbox") || rstatus=$?
if [[ $gstatus == "$rstatus" ]] \
    && cmp -s "$root/full-verbose.gnu" "$root/full-verbose.rbox" \
    && [[ -f $root/full-gnu/moved && -f $root/full-rbox/moved ]]; then
    pass=$((pass + 1))
else
    echo "FAIL mv verbose /dev/full status=$gstatus/$rstatus"
    diff -u "$root/full-verbose.gnu" "$root/full-verbose.rbox" || true
    fail=$((fail + 1))
fi

mkdir "$root/long-gnu" "$root/long-rbox"
for side in long-gnu long-rbox; do
    printf 'long move\n' >"$root/$side/$long_source"
    mkdir -p "$root/$side/$long_target"
done
gstatus=0 rstatus=0
(cd "$root/long-gnu" && LC_ALL=C "$gnu_mv" "$long_source" "$long_target" \
    >"$root/long.gnu.out" 2>"$root/long.gnu.err") || gstatus=$?
(cd "$root/long-rbox" && LC_ALL=C "$rbox" mv "$long_source" "$long_target" \
    >"$root/long.rbox.out" 2>"$root/long.rbox.err") || rstatus=$?
gnu_value=$(cd "$root/long-gnu/$long_target" && IFS= read -r value <"$long_source"; printf %s "$value")
rbox_value=$(cd "$root/long-rbox/$long_target" && IFS= read -r value <"$long_source"; printf %s "$value")
if [[ $gstatus == "$rstatus" && $gstatus == 0 \
    && $gnu_value == 'long move' && $rbox_value == 'long move' \
    && ! -e $root/long-gnu/$long_source && ! -e $root/long-rbox/$long_source ]] \
    && cmp -s "$root/long.gnu.out" "$root/long.rbox.out" \
    && cmp -s "$root/long.gnu.err" "$root/long.rbox.err"; then
    pass=$((pass + 1))
else
    echo "FAIL mv descriptor-relative long path status=$gstatus/$rstatus"
    diff -u "$root/long.gnu.err" "$root/long.rbox.err" || true
    fail=$((fail + 1))
fi

long_name=$(printf 'n%.0s' {1..255})
short_backup=$(printf 'n%.0s' {1..253})~
for policy in numbered existing; do
    mkdir "$root/backup-$policy-gnu" "$root/backup-$policy-rbox"
    printf 'new\n' >"$root/backup-$policy-gnu/source"
    printf 'new\n' >"$root/backup-$policy-rbox/source"
    printf 'old\n' >"$root/backup-$policy-gnu/$long_name"
    printf 'old\n' >"$root/backup-$policy-rbox/$long_name"
    gstatus=0 rstatus=0
    (cd "$root/backup-$policy-gnu" && LC_ALL=C "$gnu_mv" \
        "--backup=$policy" source "$long_name") || gstatus=$?
    (cd "$root/backup-$policy-rbox" && LC_ALL=C "$rbox" mv \
        "--backup=$policy" source "$long_name") || rstatus=$?
    if [[ $gstatus == "$rstatus" && $gstatus == 0 \
        && $(<"$root/backup-$policy-gnu/$short_backup") == old \
        && $(<"$root/backup-$policy-rbox/$short_backup") == old \
        && $(<"$root/backup-$policy-gnu/$long_name") == new \
        && $(<"$root/backup-$policy-rbox/$long_name") == new ]]; then
        pass=$((pass + 1))
    else
        echo "FAIL mv NAME_MAX backup policy=$policy status=$gstatus/$rstatus"
        fail=$((fail + 1))
    fi
done

root_device=$(stat -c %d "$root")
shm_device=$(stat -c %d /dev/shm 2>/dev/null || echo "$root_device")
if [[ $root_device != "$shm_device" ]]; then
    cross_root=$(mktemp -d /dev/shm/rbox-gnu-mv.XXXXXX) || exit 2
    for side in gnu rbox; do
        mkdir -p "$root/xfs-$side/tree/sub" "$cross_root/$side"
        printf 'cross data\n' >"$root/xfs-$side/tree/file"
        ln "$root/xfs-$side/tree/file" "$root/xfs-$side/tree/hard"
        ln -s file "$root/xfs-$side/tree/link"
        mkfifo "$root/xfs-$side/tree/pipe"
        truncate -s 1048576 "$root/xfs-$side/tree/sparse"
        printf tail | dd of="$root/xfs-$side/tree/sparse" bs=1 seek=1048572 \
            conv=notrunc status=none
        chmod 751 "$root/xfs-$side/tree"
        chmod 640 "$root/xfs-$side/tree/file"
        touch -t 200101010101 "$root/xfs-$side/tree" "$root/xfs-$side/tree/file"
    done
    gstatus=0 rstatus=0
    LC_ALL=C "$gnu_mv" -v "$root/xfs-gnu/tree" "$cross_root/gnu" \
        >"$root/xfs.gnu.out" 2>"$root/xfs.gnu.err" || gstatus=$?
    LC_ALL=C "$rbox" mv -v "$root/xfs-rbox/tree" "$cross_root/rbox" \
        >"$root/xfs.rbox.out" 2>"$root/xfs.rbox.err" || rstatus=$?
    sed -e "s,$root/xfs-gnu,SRC,g" -e "s,$cross_root/gnu,DST,g" \
        "$root/xfs.gnu.out" >"$root/xfs.gnu.normal"
    sed -e "s,$root/xfs-rbox,SRC,g" -e "s,$cross_root/rbox,DST,g" \
        "$root/xfs.rbox.out" >"$root/xfs.rbox.normal"
    gtree=$cross_root/gnu/tree
    rtree=$cross_root/rbox/tree
    if [[ $gstatus == "$rstatus" && $gstatus == 0 \
        && ! -e $root/xfs-gnu/tree && ! -e $root/xfs-rbox/tree \
        && $(<"$gtree/file") == 'cross data' && $(<"$rtree/file") == 'cross data' \
        && $(readlink "$gtree/link") == file && $(readlink "$rtree/link") == file \
        && -p $gtree/pipe && -p $rtree/pipe \
        && $(stat -c %i "$gtree/file") == $(stat -c %i "$gtree/hard") \
        && $(stat -c %i "$rtree/file") == $(stat -c %i "$rtree/hard") \
        && $(stat -c %a "$gtree") == 751 && $(stat -c %a "$rtree") == 751 \
        && $(stat -c %a "$gtree/file") == 640 && $(stat -c %a "$rtree/file") == 640 \
        && $(stat -c %Y "$gtree/file") == $(stat -c %Y "$rtree/file") \
        && $(stat -c %b "$gtree/sparse") -lt 2048 \
        && $(stat -c %b "$rtree/sparse") -lt 2048 \
        && -s $root/xfs.gnu.normal && -s $root/xfs.rbox.normal ]] \
        && cmp -s "$root/xfs.gnu.err" "$root/xfs.rbox.err"; then
        pass=$((pass + 1))
    else
        echo "FAIL mv cross-filesystem tree status=$gstatus/$rstatus"
        diff -u "$root/xfs.gnu.normal" "$root/xfs.rbox.normal" || true
        diff -u "$root/xfs.gnu.err" "$root/xfs.rbox.err" || true
        fail=$((fail + 1))
    fi

    for side in gnu rbox; do printf 'no copy\n' >"$root/xfs-$side-no-copy"; done
    gstatus=0 rstatus=0
    LC_ALL=C "$gnu_mv" --no-copy "$root/xfs-gnu-no-copy" "$cross_root/gnu/no-copy" \
        >"$root/no-copy.gnu.out" 2>"$root/no-copy.gnu.err" || gstatus=$?
    LC_ALL=C "$rbox" mv --no-copy "$root/xfs-rbox-no-copy" "$cross_root/rbox/no-copy" \
        >"$root/no-copy.rbox.out" 2>"$root/no-copy.rbox.err" || rstatus=$?
    sed -e "s,$root/xfs-gnu-no-copy,SRC,g" -e "s,$cross_root/gnu/no-copy,DST,g" \
        "$root/no-copy.gnu.err" >"$root/no-copy.gnu.normal"
    sed -e "s,$root/xfs-rbox-no-copy,SRC,g" -e "s,$cross_root/rbox/no-copy,DST,g" \
        "$root/no-copy.rbox.err" >"$root/no-copy.rbox.normal"
    if [[ $gstatus == "$rstatus" && $gstatus == 1 \
        && -f $root/xfs-gnu-no-copy && -f $root/xfs-rbox-no-copy \
        && ! -e $cross_root/gnu/no-copy && ! -e $cross_root/rbox/no-copy ]] \
        && cmp -s "$root/no-copy.gnu.out" "$root/no-copy.rbox.out" \
        && cmp -s "$root/no-copy.gnu.normal" "$root/no-copy.rbox.normal"; then
        pass=$((pass + 1))
    else
        echo "FAIL mv cross-filesystem --no-copy status=$gstatus/$rstatus"
        diff -u "$root/no-copy.gnu.normal" "$root/no-copy.rbox.normal" || true
        fail=$((fail + 1))
    fi

    for side in gnu rbox; do
        printf 'new local\n' >"$root/xfs-$side-backup"
        printf 'remote target\n' >"$cross_root/$side/remote"
        ln -s remote "$cross_root/$side/destination"
    done
    gstatus=0 rstatus=0
    LC_ALL=C "$gnu_mv" -b "$root/xfs-gnu-backup" "$cross_root/gnu/destination" || gstatus=$?
    LC_ALL=C "$rbox" mv -b "$root/xfs-rbox-backup" "$cross_root/rbox/destination" || rstatus=$?
    if [[ $gstatus == "$rstatus" && $gstatus == 0 \
        && $(<"$cross_root/gnu/remote") == 'remote target' \
        && $(<"$cross_root/rbox/remote") == 'remote target' \
        && $(<"$cross_root/gnu/destination") == 'new local' \
        && $(<"$cross_root/rbox/destination") == 'new local' \
        && $(readlink "$cross_root/gnu/destination~") == remote \
        && $(readlink "$cross_root/rbox/destination~") == remote ]]; then
        pass=$((pass + 1))
    else
        echo "FAIL mv cross-filesystem symlink backup status=$gstatus/$rstatus"
        fail=$((fail + 1))
    fi
elif [[ ${RBOX_GNU_MV_REQUIRE_CROSS_FS:-0} == 1 ]]; then
    echo 'mv-complex: distinct /dev/shm filesystem is required' >&2
    exit 2
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-b -f -i -n -u -v -T -Z -S.bak -tout --backup --backup=simple
    --backup=numbered --backup=none --debug --exchange --force --interactive
    --no-clobber --no-copy --no-target-directory --strip-trailing-slashes
    --suffix=.save --target-directory=out --update --update=all --update=none
    --update=none-fail --update=older --verbose --back --deb --exch --for
    --inter --no-clob --no-cop --no-target --strip --suf=.bak --target=out
    --upd=older --verb --help=x --version=x --unknown --)
operands=(a b a-hard a-sym a-sym-peer dangling existing tree tree/sub/item out other
    out-sym empty-dir missing moved '' '-dash')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    run_case empty "${argv[@]}"
done
echo "GNU mv complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
