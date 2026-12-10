#!/usr/bin/env bash
# GNU Coreutils 9.11 cp parser, effect, metadata, and seeded fuzz comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_CP_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu_prefix/bin/cp ]] || exit 2
[[ $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-cp.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir/sub" "$fixture/out" "$fixture/existing/sub"
mkdir "$fixture/links" "$fixture/updated"
mkdir -p "$fixture/private/sub"
printf private >"$fixture/private/sub/file"
chmod 700 "$fixture/private"
mkdir -p "$fixture/readonly/sub"
printf readonly >"$fixture/readonly/sub/file"
chmod -R a-w "$fixture/readonly"
mkdir -p "$fixture/parent-existing/readonly/sub"
mkdir -p "$fixture/sticky/sub"
printf sticky >"$fixture/sticky/sub/file"
chmod 1777 "$fixture/sticky"
ln -s ../a "$fixture/links/file"
ln -s ../missing "$fixture/links/dangling"
printf 'alpha\n' >"$fixture/a"
printf 'old destination\n' >"$fixture/b"
printf 'newer first\n' >"$fixture/updated/a"
printf 'newer second\n' >"$fixture/updated/hard-a"
printf 'empty replacement\n' >"$fixture/existing/sub/file"
printf 'nested\n' >"$fixture/dir/sub/file"
: >"$fixture/empty"
printf 'dash\n' >"$fixture/-dash"
ln "$fixture/a" "$fixture/hard-a"
ln -s a "$fixture/link-a"
ln -s missing "$fixture/dangling"
ln -s dir "$fixture/link-dir"
"$gnu_prefix/bin/touch" -t 200001020304.05 "$fixture/a" "$fixture/dir/sub/file"
"$gnu_prefix/bin/touch" -t 200101020304.05 "$fixture/b"
chmod 6751 "$fixture/a"
chmod 2750 "$fixture/dir/sub"
printf 'yes\nno\ny\nn\n' >"$fixture/stdin"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" cp "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cp case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'
        sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_stdin_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/stdin" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" cp "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cp stdin case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'
        sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" cp "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL cp POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'
        sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}

# The common unlink transition reports explicit and link-preserving removals.
run_case -v --remove-destination a b
run_case -av b a

# Exact parser, abbreviation, conflict, operand, diagnostic, and effect cases.
run_case
run_case a
run_case a b extra
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown a b
run_case -xyz a b
run_case --archive=x a b
run_case --target-directory
run_case --suffix
run_case -S
run_case -t
run_case -T -t out
run_case -T -t out a
run_case -ls a z
run_case -bn a b
run_case --reflink --sparse=always a z
run_case --preserve=bad a z
run_case --preserve=xattr
run_case --no-preserve=bad a z
run_case --keep-directory-symlink -x --preserve -d --no-dereference \
    --no-target-directory -v link-a empty
run_case --sparse=bad a z
run_case --reflink=bad a z
run_case --update=bad a z
run_case --backup=bad a z
run_case a z
run_case -v a z
run_case --debug a z
run_case --debug empty z
run_case -t out -r --debug a link-a link-dir
run_case a --debug '' --verbose
run_case -f a b
run_stdin_case -i a b
run_case -n a b
run_case --update=none-fail a b
run_case -u a b
run_case --update=all a b
run_case --remove-destination a b
run_case --remove-destination a ''
run_case --attributes-only a b
run_case --attributes-only --preserve=mode,timestamps a b
run_case --archive --attributes-only -l --one-file-system --no-clobber \
    --reflink=never link-a dangling
run_case -p a z
run_case --preserve a z
run_case --preserve=mode,ownership,timestamps a z
run_case --no-preserve=mode a z
run_case --no-preserve=all a z
run_case --reflink=never --sparse=never a z
run_case --reflink=never --sparse=always a z
run_case --reflink=auto a z
run_case --reflink a z
run_case -l a z
run_case -s a z
run_case -s a ''
run_case -l a ''
run_case -s -n a ''
run_case -s -u a ''
run_case -s --update=none-fail a ''
run_case a --update=none-fail '' -b --update=older -d
run_case -L -a empty -L link-a
run_case a link-dir -R --reflink=auto --parents dir --update=all link-dir
run_case a dir dir/sub/file existing -n link-dir -p --archive
run_case empty b --debug --dereference --force --interactive --keep-directory-symlink --link
run_case dir/sub/file b dir/sub/file --backup=numbered -l link-dir --dereference -P
run_case --symbolic-link empty --context dir/sub/file -b
run_case a dir -R existing --no-preserve=mode dir --remove-destination --sparse=never
run_case a -p -R -r -s -T -- link-dir
run_case -a b dir/sub/file -i --backup --preserve dir/sub/file -tout
run_case link-a --debug -R existing out --sparse=never
run_case --sparse=auto -L --update=all dir --suffix=.bak -R --verbose link-dir
run_case empty -r --update=all --sparse=always --no-clobber empty
run_case empty --backup --backup=numbered --copy-contents --debug b
run_case a --copy-contents --debug --dereference --force --interactive dangling --no-dereference
run_case a dir -R --reflink=auto b existing link-a existing --update=older
run_case -a -b -d -f -H -i --attributes-only existing dangling -s --suffix=.bak
run_case empty -b -d --update=older --force --interactive --sparse=never --link dangling
run_case a --copy-contents --debug --dereference -s -a link-a hard-a out
run_case a --target-directory=out --debug dir --remove-destination --sparse=always --recursive --link
run_case link-a dir -L --debug --no-clobber --reflink=never --strip-trailing-slashes
run_case -S.bak -tout --archive dir --force --parents dir/sub/file --reflink=never dangling --dereference
run_case empty -r empty -H -H -i -l
run_case empty link-dir --debug --sparse=never --no-clobber
run_case --backup=numbered --copy-contents --debug -a -b existing link-a
run_case a dir --sparse=auto -tout link-a missing -s -a out missing
run_case -S.bak -tout --archive dir --sparse=always --backup=numbered --keep-directory-symlink link-dir --debug
run_case -S.bak -tout --archive --attributes-only --backup existing link-a --debug --dereference --force out missing
run_case a existing -a dir out link-dir
run_case -R --target-directory=out existing link-a -d -f hard-a -i -l b out
run_case a --context -n --copy-contents --force --interactive --keep-directory-symlink --attributes-only -T -u -v -x -Z --force ''
run_case --link --interactive --no-target-directory dir --recursive existing --verbose
run_case --recursive b dir/sub/file dir --parents link-dir dangling hard-a out
run_case -a a --suffix=.bak --remove-destination --sparse=auto --sparse=always '' --sparse=never --suffix=.bak --no-dereference
run_case -v '' --reflink=never --parents dir/sub/file link-dir -d -v
# Parent spelling and source/destination attribute lookup ordering.
run_case -v --parents dir//sub///file out
run_case -av --parents ./dir//sub///file out
run_case --parents a/sub/file out
run_case --parents --preserve=mode a/sub/file out
run_case --parents dir/sub/file a
run_case --parents --preserve=timestamps dir/sub/file a
run_case -v --parents dir/sub/file out
run_case -v --parents dir/sub/file .
run_case -v --parents dir/sub/file dir/sub/file out
run_case -rv links out
run_case -rvl links out
run_case -rvPl links out
run_case --recursive dir --archive --dereference -x --interactive \
    --keep-directory-symlink link-dir --symbolic-link -s -T
run_case -rT dir link-dir
run_case -rT dir dir
run_case -rlT dir dir
run_case -rT --copy-contents --keep-directory-symlink dir link-dir
# GNU cp-parents.sh: explicit no-preserve mode applies to new parents too.
run_case --parents --no-preserve=mode private/sub/file out
run_case -a --parents --no-preserve=mode private/sub/file out
run_case --parents --no-preserve=all private/sub/file out
run_case -a --parents --no-preserve=mode --preserve=mode private/sub/file out
run_case -r readonly out
run_case -a readonly out
run_case -r --no-preserve=mode readonly out
run_case -r --preserve=mode readonly out
run_case --parents readonly/sub/file out
run_case -a --parents readonly/sub/file out
run_case --parents readonly/sub/missing out
run_case -a --parents readonly/sub/file parent-existing
run_case --parents readonly/sub/missing parent-existing
run_case --parents sticky/sub/file out
run_case -a --parents sticky/sub/file out
run_case --parents --preserve=ownership sticky/sub/file out
run_case --parents --preserve=mode sticky/sub/file out
run_case --parents --no-preserve=mode sticky/sub/file out
run_case --parents --preserve=ownership --no-preserve=mode sticky/sub/file out
run_case --preserve=ownership a z
run_case --preserve=ownership --no-preserve=mode a z
run_case --preserve=ownership a b
run_case --preserve=mode,ownership a b
run_case -r sticky out
run_case -a sticky out
run_case -r --preserve=ownership sticky out
run_case -r --preserve=mode sticky out
run_case -r --no-preserve=mode sticky out
run_case -r --preserve=ownership --no-preserve=mode sticky out
saved_mask=$(umask)
umask 077
run_case -r sticky out
run_case -r --preserve=ownership --no-preserve=mode sticky out
run_case --parents --preserve=ownership sticky/sub/file out
run_case --parents --preserve=ownership --no-preserve=mode sticky/sub/file out
umask "$saved_mask"
run_case --target-directory=dangling a
run_case --target-directory=missing a
run_case --target-directory=b a
run_case a b/sub/file
# UPDATE_OLDER records skipped inodes and reconstructs links on later skips.
run_case -au --debug -b a a out
run_case -aHu --debug -b link-a link-a out
run_case -u --debug a a a out
run_case -au --debug a hard-a a hard-a out
run_case -u --debug a hard-a updated
run_case -au --debug a hard-a updated
# Recursive leaves use the same skip, backup, link, and debug transitions.
run_case -ruT --debug dir existing
run_case -rT --update=none --debug dir existing
run_case -rT --update=none-fail --debug dir existing
run_case -aruT --debug dir existing
run_case -rvT --backup=numbered dir existing
run_case -rHv links out
run_case -rLv links out
run_case -S.bak -tout empty link-dir --sparse=auto existing link-a --debug \
    dangling link-a --sparse=auto missing --update=none -d --update=older -a -b -d -f -H -Z
run_case -rvs links out
run_case --recursive b dir/sub/file link-dir dir/sub/file --sparse=never \
    --sparse=never link-dir out $'line\nname' out --update=none -v
run_case -s -i a ''
run_case -sf a b
run_case -d link-a z
run_case -P link-a z
run_case -L link-a z
run_case -H link-a z
run_case dangling z
run_case -P dangling z
run_case -R dir z
run_case -r dir z
run_case -a dir z
run_case -RL link-dir z
run_case -RH link-dir z
run_case -RP link-dir z
run_case --recursive --copy-contents dir z
run_case --recursive --one-file-system dir z
run_case --recursive --keep-directory-symlink dir z
run_case -R dir existing
run_case -R --remove-destination dir existing
run_case --archive --debug --backup dir existing
run_case -a --no-dereference -d -f existing -i b -L
run_case dir dir/sub/file -r -s -T -u -H -i
run_case --archive --attributes-only --backup dir dir/sub/file
run_case --parents dir/sub/file out
run_case --parents --preserve=mode,timestamps dir/sub/file out
run_case --target-directory=out a empty
run_case -t out a empty
run_case -r -t out a b dir/sub/file existing out
run_case -T a z
run_case -T a out
run_case -T -i dir/sub/file existing
run_case -T -n dir/sub/file existing
run_case -T --update=none-fail dir/sub/file existing
run_case --strip-trailing-slashes dir/ z
run_case --backup a b
run_case a --no-target-directory --backup existing --copy-contents --preserve
run_case --backup=simple a b
run_case --backup=numbered a b
run_case --backup=existing a b
run_case -bS.bak a b
run_case --context a z
run_case --context=system_u:object_r:tmp_t:s0 a z
run_case -Z a z
run_case -- -dash z
run_case a -v z
run_posix_case a -v z
run_posix_case -v a z
run_posix_case link-a ''

# Deterministic random argv generation covers every short and long option.
# The fixture is tiny, contains no device or FIFO, and each invocation gets a
# disposable copy, so every generated mutation is bounded.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-a -f -H -i -l -L -n -P -p -R -r -s -T -u -v -x -d -b -Z
    --archive --attributes-only --backup --backup=simple --backup=numbered
    --copy-contents --debug --dereference --force --interactive --link
    --no-clobber --no-dereference --no-preserve=mode --no-target-directory
    --one-file-system --parents --preserve --preserve=mode,timestamps,links
    --recursive --reflink=auto --reflink=never --remove-destination
    --sparse=auto --sparse=always --sparse=never --strip-trailing-slashes
    --suffix=.bak --symbolic-link --target-directory=out --update=all
    --update=none --update=none-fail --update=older --verbose
    --keep-directory-symlink --context --help --version --unknown -xyz --)
operands=(a b empty dir dir/sub/file existing link-a link-dir dangling hard-a
    out missing -dash --help '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 4; operand_count=$((REPLY + 1))
    for ((i=0; i<operand_count; i++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    rand_below 3
    case $REPLY in
        0) run_case "${argv[@]}" ;;
        1) run_stdin_case "${argv[@]}" ;;
        2) run_posix_case "${argv[@]}" ;;
    esac
done

# Metadata snapshots normalize inode numbers to first-seen hard-link groups.
snapshot()
{
    local tree=$1 output=$2 path key group next_group=0 paths=$2.paths
    declare -A groups=()
    : >"$output"
    (cd "$tree" && find . -mindepth 1 -print0 | sort -z) >"$paths"
    while IFS= read -r -d '' path; do
        key=$("$gnu_prefix/bin/stat" -c '%d:%i' -- "$tree/$path")
        if [[ -z ${groups[$key]+x} ]]; then
            next_group=$((next_group + 1)); groups[$key]=$next_group
        fi
        group=${groups[$key]}
        printf '%q|' "$path" >>"$output"
        "$gnu_prefix/bin/stat" -c "%F|%a|%u:%g|%s|%y|%b|%h|link-group=$group" \
            -- "$tree/$path" >>"$output"
        if [[ -L $tree/$path ]]; then
            printf 'target=' >>"$output"; readlink "$tree/$path" >>"$output"
        elif [[ -f $tree/$path ]]; then
            "$gnu_prefix/bin/sha256sum" "$tree/$path" | awk '{print "sha256=" $1}' >>"$output"
        fi
    done <"$paths"
    rm -f "$paths"
}

run_metadata_archive()
{
    local case_root=$root/metadata-archive
    mkdir -p "$case_root/seed/src/sub" "$case_root/gnu" "$case_root/rbox"
    printf 'metadata\n' >"$case_root/seed/src/file"
    printf 'nested metadata\n' >"$case_root/seed/src/sub/nested"
    ln "$case_root/seed/src/file" "$case_root/seed/src/hard"
    ln -s file "$case_root/seed/src/link"
    chown -R 123:456 "$case_root/seed/src"
    chown -h 321:654 "$case_root/seed/src/link"
    chmod 6751 "$case_root/seed/src/file"
    chmod 2750 "$case_root/seed/src/sub"
    "$gnu_prefix/bin/touch" -t 200203040506.07 "$case_root/seed/src" \
        "$case_root/seed/src/file" "$case_root/seed/src/hard" "$case_root/seed/src/sub" \
        "$case_root/seed/src/sub/nested"
    "$gnu_prefix/bin/touch" -h -t 200304050607.08 "$case_root/seed/src/link"
    "$gnu_prefix/bin/cp" -a "$case_root/seed/." "$case_root/gnu/"
    "$gnu_prefix/bin/cp" -a "$case_root/seed/." "$case_root/rbox/"
    (cd "$case_root/gnu" && "$gnu_prefix/bin/cp" -a src out) >"$case_root/g.out" 2>"$case_root/g.err"; local gs=$?
    mkdir "$case_root/bin"; ln -s "$rbox" "$case_root/bin/cp"
    (cd "$case_root/rbox" && "$case_root/bin/cp" -a src out) >"$case_root/r.out" 2>"$case_root/r.err"; local rs=$?
    snapshot "$case_root/gnu/out" "$case_root/g.snapshot"
    snapshot "$case_root/rbox/out" "$case_root/r.snapshot"
    if [[ $gs == "$rs" ]] && cmp -s "$case_root/g.out" "$case_root/r.out" \
        && cmp -s "$case_root/g.err" "$case_root/r.err" \
        && cmp -s "$case_root/g.snapshot" "$case_root/r.snapshot"; then
        pass=$((pass + 1))
    else
        echo 'FAIL cp metadata/archive snapshot'; diff -u "$case_root/g.snapshot" "$case_root/r.snapshot" || true
        fail=$((fail + 1))
    fi
}
run_metadata_archive

echo "GNU cp complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
