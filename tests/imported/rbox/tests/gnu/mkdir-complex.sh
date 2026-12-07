#!/usr/bin/env bash
# Metadata-aware GNU Coreutils 9.11 mkdir differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "mkdir-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=${RBOX_GNU_MKDIR:-$gnu_prefix/bin/mkdir}
gnu_stat=${RBOX_GNU_STAT:-$gnu_prefix/bin/stat}
iterations=${RBOX_GNU_MKDIR_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

pass=0 fail=0 case_number=0
run_case()
{
    local mask=$1 environment=$2
    shift 2
    local root gs rs gstatus rstatus gnu_bin
    root=$(mktemp -d /tmp/rbox-gnu-mkdir.XXXXXX) || exit 2
    gs=$root/gnu
    rs=$root/rbox
    gnu_bin=$root/gnu-bin
    mkdir "$gs" "$rs" "$gnu_bin"
    mkdir -m 751 "$gs/existing" "$rs/existing" "$gs/target" "$rs/target"
    mkdir "$gs/existing/nested" "$rs/existing/nested"
    printf existing >"$gs/file"
    printf existing >"$rs/file"
    ln -s target "$gs/slink"
    ln -s target "$rs/slink"
    ln -s missing "$gs/dangling"
    ln -s missing "$rs/dangling"
    ln -s "$gs/target" "$gs/absolute-link"
    ln -s "$rs/target" "$rs/absolute-link"
    ln -s "$gnu" "$gnu_bin/mkdir"
    case_number=$((case_number + 1))

    set +e
    (
        cd "$gs"
        umask "$mask"
        if [[ $environment == posix ]]; then
            env POSIXLY_CORRECT=1 PATH="$gnu_bin:$PATH" mkdir "$@"
        else
            PATH="$gnu_bin:$PATH" mkdir "$@"
        fi
    ) >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    gstatus=$?
    (
        cd "$rs"
        umask "$mask"
        if [[ $environment == posix ]]; then
            env POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=mkdir "$rbox" mkdir "$@"
        else
            _RBOX_TEST_NATIVE_COREUTILS=mkdir "$rbox" mkdir "$@"
        fi
    ) >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    rstatus=$?
    set -e

    snapshot_tree "$gs" "$root/gnu.tree"
    snapshot_tree "$rs" "$root/rbox.tree"
    # Absolute symlink payloads necessarily contain the side-specific root.
    sed "s|$gs|ROOT|g" "$root/gnu.tree" >"$root/gnu.normalized"
    sed "s|$rs|ROOT|g" "$root/rbox.tree" >"$root/rbox.normalized"
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stdout" "$root/rbox.stdout" \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr" \
        && cmp -s "$root/gnu.normalized" "$root/rbox.normalized"; then
        pass=$((pass + 1))
    else
        echo "FAIL mkdir case=$case_number umask=$mask env=$environment argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stdout" "$root/rbox.stdout" || true
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        diff -u "$root/gnu.normalized" "$root/rbox.normalized" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

# Keep the differential harness independent of the applet under test.  The
# bootstrap image intentionally maps `find` to Rbox, whose GNU find audit is a
# separate gate; Bash's globstar supplies the paths and pinned GNU stat records
# the metadata here.
snapshot_tree()
{
    local directory=$1 output=$2 path
    (
        cd "$directory"
        shopt -s dotglob nullglob globstar
        for path in ./**; do
            [[ $path == . ]] && continue
            "$gnu_stat" -c '%n\t%F\t%a' "$path"
        done
    ) | LC_ALL=C sort >"$output"
}

run_stdout_failure()
{
    local root gs rs gstatus rstatus
    root=$(mktemp -d /tmp/rbox-gnu-mkdir-full.XXXXXX) || exit 2
    gs=$root/gnu
    rs=$root/rbox
    mkdir "$gs" "$rs"
    case_number=$((case_number + 1))
    set +e
    (cd "$gs" && "$gnu" "$@") >/dev/full 2>"$root/gnu.stderr"
    gstatus=$?
    (cd "$rs" && _RBOX_TEST_NATIVE_COREUTILS=mkdir "$rbox" mkdir "$@") \
        >/dev/full 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    snapshot_tree "$gs" "$root/gnu.tree"
    snapshot_tree "$rs" "$root/rbox.tree"
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr" \
        && cmp -s "$root/gnu.tree" "$root/rbox.tree"; then
        pass=$((pass + 1))
    else
        echo "FAIL mkdir stdout-full case=$case_number argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        diff -u "$root/gnu.tree" "$root/rbox.tree" || true
        fail=$((fail + 1))
    fi
    rm -rf "$root"
}

# Complete option parser, abbreviations, permutation, quoting, path traversal,
# existing-object policy, and verbose output.
run_case 022 default
run_case 022 default --help
run_case 022 default --version
run_stdout_failure --help
run_stdout_failure --version
run_stdout_failure -v created
run_case 022 default --help=x
run_case 022 default --version=x
run_case 022 default --unknown
run_case 022 default --ver
run_case 022 default --vers
run_case 022 default -x
run_case 022 default -m
run_case 022 default --mode
run_case 022 default --mode=755
run_case 022 default --context=ctx context-dir
run_case 022 default --context context-dir
run_case 022 default -Z z-dir
run_case 022 default -Zctx z-dir
run_case 022 default --con=ctx context-dir
run_case 022 default --m=700 mode-dir
run_case 022 default operand --parents --verbose
run_case 022 posix operand --parents --verbose
run_case 022 default -- -dash
run_case 022 default existing
run_case 022 default -p existing
run_case 022 default -p existing/nested
run_case 022 default file
run_case 022 default -p file/child
run_case 022 default -p dangling/child
run_case 022 default -p slink/child
run_case 022 default -p absolute-link/child
run_case 022 default -pv p//q///r/
run_case 022 default -p d1/.
run_case 022 default -p d2/..
run_case 022 default -p . .. /
run_case 022 default -v 'space name' "quote'name" 'back\slash' $'line\nname'
run_case 022 default -p -m700 parent/child parent/other
run_case 022 default -p -m000 existing existing/new

# GNU mode_compile/mode_adjust grammar, directory-X behavior, special bits,
# copies, exact final modes, and ancestor modes under every representative mask.
for mask in 000 002 022 027 077 777; do
    for mode in 000 1 016 312 0644 0755 0777 1777 2755 4755 7777 10000 \
        +777 +7777 -111 -7777 =755 =rw =+x =+X u= g= o= a=rw u=rwX \
        u+x,g=u,o=g go=u u+r-w+x u+X a+X u+s g+s a+s o+s a+t u+t \
        ugo+rwx u+r,g-w,o=x u=rw,g=u,o=g u+u g+o o+u u+go u+7 bad \
        '' ',' 'u+'; do
        run_case "$mask" default -m "$mode" mode-dir
        run_case "$mask" default -p -m "$mode" parent/final
    done
done

# Stable randomized flags, modes, operands, clusters, `--`, and POSIX parsing.
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
options=(-p -v -Z -pv -pm700 -m700 -m u+x --mode=644 --mode u=rw,g=u,o=g
    --parents --verbose --context --context=ctx --m=+x --con=ctx --help
    --version --help=x --unknown -x --)
operands=(a b existing existing/nested file file/child slink/child dangling/child
    'p//q///r/' 'd/.' 'd/..' '-m' '--mode=600' 'space name' $'line\nname')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7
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
    rand_below 512
    mask=$(printf '%03o' "$REPLY")
    rand_below 2
    [[ $REPLY == 0 ]] && environment=default || environment=posix
    run_case "$mask" "$environment" "${argv[@]}"
done

echo "GNU mkdir complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
