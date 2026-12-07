#!/usr/bin/env bash
# GNU Coreutils 9.11 install parser, effect, metadata, and seeded fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "install-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_INSTALL_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-install.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/gnu-bin"
gnu=$root/gnu-bin/install
ln -s "$prefix/bin/ginstall" "$gnu"
fixture=$root/fixture
mkdir -p "$fixture/out" "$fixture/existing" "$fixture/dir/sub"
printf 'alpha\n' >"$fixture/a"
printf 'beta\n' >"$fixture/b"
printf 'old\n' >"$fixture/existing/a"
printf 'nested\n' >"$fixture/dir/sub/file"
: >"$fixture/empty"
printf 'dash\n' >"$fixture/-dash"
ln -s a "$fixture/link-a"
ln -s missing "$fixture/dangling"
chmod 640 "$fixture/a"
/opt/gnu/coreutils-9.11/bin/touch -t 200102030405.06 "$fixture/a"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=install RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" install "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL install case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=install RBOX_GNU_POSIXLY_CORRECT=1 \
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" install "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL install POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}

run_case --help
run_case --version
run_case --he
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -g
run_case -m
run_case -o
run_case -S
run_case -t
run_case --group
run_case --mode
run_case --owner
run_case --suffix
run_case --target-directory
run_case --strip-program
run_case --compare=x
run_case --directory=x
run_case --backup=bad a z
run_case --backup=bad - -v --back new/a/b
run_case --backup=none a z
run_case --backup=simple a z
run_case --backup=numbered a z
run_case --backup=existing a z
run_case --backup a z
run_case -b a z
run_case -c a z
run_case -C a z
run_case -D a new/parent/z
run_case --debug a z
run_case --debug empty z
run_case -v a z
run_case -p a z
run_case -Z a z
run_case --context a z
run_case --context=foo a z
run_case --preserve-context a z
run_case --strip-program=false a z
run_case -s --strip-program=false a z
run_case -s --strip-program=missing-strip a z
run_case -s a z
run_case -Cs a z
run_case -ds out
run_case -dt out a
run_case -T -t out a
run_case -t out -t existing a
run_case
run_case a
run_case a z extra
run_case a z
run_case a out
run_case a b out
run_case -t out a b
run_case --target-directory=out a b
run_case -T a z
run_case -T a out
run_case -bvT b out
run_case -- -dash z
run_case a -v z
run_posix a -v z
run_posix -v a z
run_case -m 0 a z
run_case -m 755 a z
run_case -m 4755 a z
run_case -m +w a z
run_case -m ug+rw,o+r a z
run_case -m u=rw,go= a z
run_case -m a+X a z
run_case -m invalid a z
run_case -d newdir
run_case -d -m 0 newdir
run_case -d -m 754 new/a/b
run_case -d -m u+rwx,g+rx,o+r new/a/b
run_case -dv new/a/b
run_case -o root -g root a z
run_case -o 0 -g 0 a z
run_case -o 0x0 -g 00 a z
run_case -o missing-user a z
run_case -g missing-group a z
run_case -o 4294967296 a z
run_case -g 4294967296 a z
run_case -b a existing/a
run_case -bS.bak a existing/a
run_case --backup=numbered a existing/a
run_case --backup=existing a existing/a
run_case -C a z
run_case -C a existing/a
run_case -Cv a existing/a
run_case -p a z
run_case -pv a z
run_case link-a z
run_case dangling z
run_case dir z
run_case empty z
run_case -b empty ''
run_case a a
run_case /dev/null z

# modechange.c applies only dir_mode_bits to an existing final directory.
# Tree content comparison does not inspect metadata, so assert it directly.
for mode_spec in 'u+r' 'g-w' 'a+X' 'u=rw'; do
    case_number=$((case_number + 1))
    mode_root=$root/mode-$case_number
    mkdir -p "$mode_root/g/d" "$mode_root/r/d"
    chmod 1750 "$mode_root/g/d" "$mode_root/r/d"
    set +e
    (cd "$mode_root/g" && LC_ALL=C "$gnu" -d -m "$mode_spec" d) \
        >"$mode_root/g.out" 2>"$mode_root/g.err"; gs=$?
    (cd "$mode_root/r" && LC_ALL=C "$rbox" install -d -m "$mode_spec" d) \
        >"$mode_root/r.out" 2>"$mode_root/r.err"; rs=$?
    set -e
    "$prefix/bin/stat" -c '%a:%u:%g' "$mode_root/g/d" >"$mode_root/g.meta"
    "$prefix/bin/stat" -c '%a:%u:%g' "$mode_root/r/d" >"$mode_root/r.meta"
    if [[ $gs == "$rs" ]] && cmp -s "$mode_root/g.out" "$mode_root/r.out" \
        && cmp -s "$mode_root/g.err" "$mode_root/r.err" \
        && cmp -s "$mode_root/g.meta" "$mode_root/r.meta"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL install existing-directory mode=$mode_spec status=$gs/$rs"
        diff -u "$mode_root/g.meta" "$mode_root/r.meta" || true
        diff -u "$mode_root/g.err" "$mode_root/r.err" || true
    fi
done

# copy.c's REFLINK_AUTO/SPARSE_AUTO path must retain holes rather than merely
# produce byte-identical, fully allocated output.
case_number=$((case_number + 1))
sparse_root=$root/sparse-$case_number
mkdir -p "$sparse_root/g" "$sparse_root/r"
"$prefix/bin/truncate" -s 64M "$sparse_root/g/source"
"$prefix/bin/cp" --sparse=always "$sparse_root/g/source" "$sparse_root/r/source"
set +e
(cd "$sparse_root/g" && LC_ALL=C "$gnu" source out) \
    >"$sparse_root/g.out" 2>"$sparse_root/g.err"; gs=$?
(cd "$sparse_root/r" && LC_ALL=C "$rbox" install source out) \
    >"$sparse_root/r.out" 2>"$sparse_root/r.err"; rs=$?
set -e
"$prefix/bin/stat" -c '%s:%b' "$sparse_root/g/out" >"$sparse_root/g.meta"
"$prefix/bin/stat" -c '%s:%b' "$sparse_root/r/out" >"$sparse_root/r.meta"
if [[ $gs == "$rs" ]] && cmp -s "$sparse_root/g.out" "$sparse_root/r.out" \
    && cmp -s "$sparse_root/g.err" "$sparse_root/r.err" \
    && cmp -s "$sparse_root/g.meta" "$sparse_root/r.meta"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1))
    echo "FAIL install sparse-auto status=$gs/$rs"
    diff -u "$sparse_root/g.meta" "$sparse_root/r.meta" || true
    diff -u "$sparse_root/g.err" "$sparse_root/r.err" || true
fi

# close_stdin delegates to close_stdout. Exercise early and normal verbose
# exits with a failed standard-output device.
for output_case in help version file directory; do
    case_number=$((case_number + 1))
    output_root=$root/output-$case_number
    mkdir -p "$output_root/g" "$output_root/r"
    printf 'payload\n' >"$output_root/g/a"
    "$prefix/bin/cp" "$output_root/g/a" "$output_root/r/a"
    case $output_case in
        help) argv=(--help) ;;
        version) argv=(--version) ;;
        file) argv=(-v a z) ;;
        directory) argv=(-dv new/a) ;;
    esac
    set +e
    (cd "$output_root/g" && LC_ALL=C "$gnu" "${argv[@]}") \
        >/dev/full 2>"$output_root/g.err"; gs=$?
    (cd "$output_root/r" && LC_ALL=C "$rbox" install "${argv[@]}") \
        >/dev/full 2>"$output_root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$output_root/g.err" "$output_root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL install /dev/full=$output_case status=$gs/$rs"
        diff -u "$output_root/g.err" "$output_root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-b -c -C -d -D -p -T -v -Z -m755 -m+w -g0 -o0 -S.bak -tout
    --backup --backup=simple --backup=numbered --compare --debug --directory
    --group=0 --mode=640 --mode=ug+rw,o+r --no-target-directory --owner=0
    --preserve-timestamps --strip-program=false --suffix=.bak
    --target-directory=out --verbose --context --context=foo
    --preserve-context --help=x --version=x --unknown --)
operands=(a b empty link-a dangling dir out existing/a z new/a/b -dash '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    rand_below 2
    if ((REPLY == 0)); then run_case "${argv[@]}"; else run_posix "${argv[@]}"; fi
done

echo "GNU install complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
