#!/usr/bin/env bash
# Metadata-aware GNU Coreutils 9.11 mknod differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "mknod-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_MKNOD:-$gnu_prefix/bin/mknod}
gnu_stat=${RBOX_GNU_STAT:-$gnu_prefix/bin/stat}
iterations=${RBOX_GNU_MKNOD_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

pass=0 fail=0 case_number=0

# Keep this command-specific harness independent of Rbox find.  Bash supplies
# the path traversal and the pinned GNU stat binary supplies the metadata.
snapshot_tree()
{
    local directory=$1 output=$2 path
    (
        cd "$directory"
        shopt -s dotglob nullglob globstar
        for path in ./**; do
            [[ $path == . ]] && continue
            "$gnu_stat" -c '%n\t%F\t%a\t%t:%T' "$path"
        done
    ) | LC_ALL=C sort >"$output"
}

run_case()
{
    local mask=$1 environment=$2
    shift 2
    local root gs rs gnu_bin
    root=$(mktemp -d /tmp/rbox-gnu-mknod.XXXXXX) || exit 2
    gs=$root/gnu
    rs=$root/rbox
    gnu_bin=$root/gnu-bin
    mkdir "$gs" "$rs" "$gs/dir" "$rs/dir" "$gnu_bin"
    ln -s "$gnu" "$gnu_bin/mknod"
    printf existing >"$gs/existing"
    printf existing >"$rs/existing"
    ln -s missing "$gs/dangling"
    ln -s missing "$rs/dangling"
    case_number=$((case_number + 1))

    set +e
    (
        cd "$gs"
        umask "$mask"
        if [[ $environment == posix ]]; then
            env POSIXLY_CORRECT=1 PATH="$gnu_bin:$PATH" mknod "$@"
        else
            PATH="$gnu_bin:$PATH" mknod "$@"
        fi
    ) >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    local gstatus=$?
    (
        cd "$rs"
        umask "$mask"
        if [[ $environment == posix ]]; then
            env POSIXLY_CORRECT=1 "$rbox" mknod "$@"
        else
            "$rbox" mknod "$@"
        fi
    ) >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    local rstatus=$?
    set -e

    snapshot_tree "$gs" "$root/gnu.tree"
    snapshot_tree "$rs" "$root/rbox.tree"
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stdout" "$root/rbox.stdout" \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr" \
        && cmp -s "$root/gnu.tree" "$root/rbox.tree"; then
        pass=$((pass + 1))
    else
        echo "FAIL mknod case=$case_number umask=$mask env=$environment argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stdout" "$root/rbox.stdout" || true
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        diff -u "$root/gnu.tree" "$root/rbox.tree" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

run_stdout_failure()
{
    local root gstatus rstatus
    root=$(mktemp -d /tmp/rbox-gnu-mknod-full.XXXXXX) || exit 2
    case_number=$((case_number + 1))
    set +e
    "$gnu" "$@" > /dev/full 2>"$root/gnu.stderr"
    gstatus=$?
    "$rbox" mknod "$@" > /dev/full 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL mknod stdout-full case=$case_number argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

# Complete options, operand arity, type mnemonics, and numeric bases/ranges.
run_case 022 default
run_case 022 default --help
run_case 022 default --version
run_case 022 default --help=x
run_case 022 default --version=x
run_case 022 default --unknown
run_case 022 default -x
run_case 022 default -m
run_case 022 default --mode
run_case 022 default --context=ctx f p
run_case 022 default --context f p
run_case 022 default -Z f p
run_case 022 default --con=ctx f p
run_case 022 default --m=600 f p
run_case 022 default f p --mode=600
run_case 022 posix f p --mode=600
run_case 022 default -- -m p
run_case 022 default f
run_case 022 default f b
run_case 022 default f b 1
run_case 022 default f p 1
run_case 022 default f p 1 2
run_case 022 default f x 1 2
run_case 022 default existing p
run_case 022 default dir/f p
run_case 022 default dangling p
run_case 022 default $'line\nname' p
run_case 022 default f c ' 1' 3
run_case 022 default f c $'\t+0x1' $'\v03'
run_case 022 default f c '1 ' 3
run_case 022 default f c 00 0Xf
run_case 022 default f c 4095 1048575
run_case 022 default f c 4096 0
run_case 022 default f c 0 1048576
run_case 022 default f c 16367 0
run_case 022 default f c 18446744073709551615 0
run_case 022 default f c 18446744073709551616 0
run_stdout_failure --help
run_stdout_failure --version

for spec in 'p' 'pipe' 'potato' 'b 0 0' 'block 1 0' 'buffered 0x1 03' \
    'c 0 0' 'character 1 3' 'u 01 0x3' 'unbuffered +1 +3' \
    'c  1 3' 'b 4294967295 4294967295' 'b 4294967296 0' \
    'c -1 0' 'c 09 0' 'c 0x 0' 'c 0 1x' 'x 1 2' '' ; do
    read -r -a words <<<"$spec"
    run_case 022 default f "${words[@]}"
done

# Shared GNU mode_compile/mode_adjust behavior under restrictive umasks.
for mask in 000 002 022 027 077 777; do
    for mode in 000 0644 0777 7777 10000 +777 +7777 -111 =644 =rw +x -w = \
        u= g= o= a=rw u=rwX u+x,g=u,o=g u+r-w+x a+X u+s g+s a+t \
        u+r,g-w,o=x u=rw,g=u,o=g u+u g+o o+u u+7 bad '' ',' 'u+'; do
        run_case "$mask" default -m "$mode" f p
    done
done

# Stable random combinations of every flag family, operands, `--`, and POSIX mode.
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(-Z --context --context=ctx -m600 -m u+x --mode=644 \
    --mode u=rw,g=u,o=g --m=+x --con=ctx --help --version --help=x \
    --unknown -x --)
operands=(f p b c u pipe character 0 1 03 0x3 4294967296 bad existing dir/f '-m' '--mode=600')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; count=$((REPLY + 1))
    for ((i=0; i<count; i++)); do
        rand_below 3
        if ((REPLY == 0)); then
            rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
        else
            rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
        fi
    done
    rand_below 8; mask=$(printf '%03o' "$REPLY")
    rand_below 2; [[ $REPLY == 0 ]] && environment=default || environment=posix
    run_case "$mask" "$environment" "${argv[@]}"
done

echo "GNU mknod complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
