#!/usr/bin/env bash
# GNU Coreutils 9.11 shred parser, overwrite, removal, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_shred=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/shred
iterations=${RBOX_GNU_SHRED_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
RBOX_GNU_LD_LIBRARY_PATH=${RBOX_GNU_LD_LIBRARY_PATH:-/host/lib/aarch64-linux-gnu:/host/usr/lib/aarch64-linux-gnu:/host/usr/lib}
export RBOX_GNU_LD_LIBRARY_PATH
[[ -x $runner && -x $rbox && -x $gnu_shred && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-shred.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf 'thirteen-byte' >"$fixture/a"
: >"$fixture/empty"
printf 'remove this' >"$fixture/remove-me"
printf 'collision' >"$fixture/test"
printf odd >"$fixture/odd"$'\xff'"name"
for name in 0 1 2 3 4 5 6 7 8 9 {a..z} {A..Z} _ 000; do : >"$fixture/$name"; done
dd if=/dev/zero bs=131072 count=1 2>/dev/null | tr '\0' U >"$fixture/random"
printf tiny >"$fixture/short-random"
dd if=/dev/zero bs=140000 count=1 2>/dev/null | tr '\0' U >"$fixture/phase-random"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    local -a environment=(RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_NATIVE=shred
        RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1)
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" shred "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else printf 'FAIL shred case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n';
        sed -n '1,360p' "$root/result"; fail=$((fail + 1)); fi
    unset case_posix
}

# Complete option grammar, abbreviations, clusters, permutation, and errors.
run_case
run_case --help
run_case --version
run_case --he
run_case --ver
for option in -f -u -v -x -z -fuvxz -zxvuf --force --for --exact --ex --verbose --verb --zero --ze; do
    run_case -n0 "$option" a
done
run_case -n0 a -x
case_posix=1; run_case -n0 a -v
case_posix=1; run_case -n0 a --zero
run_case a -n0 -z -s0
run_case -n0 -- a
run_case -n0 -- -x
run_case -n0 --remove a
run_case -n0 --remove=unlink remove-me
run_case -n0 --remove=wipe remove-me
run_case -n0 --remove=wipesync remove-me
run_case -n0 --remove=u remove-me
run_case -n0 --remove=wi remove-me
run_case -n0 --remove=wipes remove-me
run_case -n0 --remove=none a
run_case -n0 --remove= a
run_case --help=x
run_case --version=x
run_case --force=x a
run_case --exact=x a
run_case --verbose=x a
run_case --zero=x a
run_case --unknown
run_case -q
run_case -fq
run_case -n
run_case -s
run_case --iterations
run_case --size
run_case --random-source
run_case --random=random a
run_case --random-source=random --random-source=random -n0 a
run_case --random-source=random --random-source=short-random -n0 a

# Numeric grammar, base detection, suffixes, overflow, and bounded effects.
for passes in 0 1 2 3 4 5 10 20 25 26; do
    run_case --random-source=random -x -s33 -n"$passes" a
    run_case --random-source=random --exact --size=33 --iterations="$passes" a
done
for passes in '' -1 +1 1x 0x1 01 18446744073709551615 18446744073709551616 999999999999999999999999; do
    run_case -n "$passes" a
done
for size in 0 1 2 6 7 8 13 010 0x10 1c 1b 1B 1K 1KB 1KiB 2k 3K; do
    run_case --random-source=random -x -n1 -s"$size" a
done
for size in -2 +1 08 0x 1Ki 1kB 1D 1Q 9223372036854775808 999999999999999999999999; do
    run_case -n0 -s"$size" a
done

# File sizing, zero pass, random-source exhaustion, types, diagnostics, stdout.
run_case --random-source=random -n1 a
run_case --random-source=random -x -n1 a
run_case --random-source=random -x -n3 -z a
run_case --random-source=random -x -n0 -z -s13 a
run_case --random-source=random -x -n1 -s0 empty
run_case --random-source=short-random -x -n1 -s64 a
run_case --random-source=dir -x -n1 -s64 a
run_case -n0 missing
run_case -n0 dir
run_case -n0 a/
run_case -n0 dir/
run_case --random-source=random -x -v -n19 -s4096 a
run_case --random-source=random -x -n1 -s3 "odd"$'\xff'"name"
run_case -n0 -s0 -
run_case -n0 -z -s16 -
run_case --random-source=random -v -u a
run_case --random-source=random -v -u empty
run_case --random-source=random -v -u -n20 -s4096 a
run_case -n0 -v --remove=wipe test
# Exhaust the second random pass after a 0x249 fixed pass. The resulting tree
# observes the three-byte pattern across GNU's 60-KiB chunk boundary.
run_case --random-source=phase-random -x -n10 -s131073 a

# close_stdout and write-offset diagnostics.
compare_full()
{
    local gstatus=0 rstatus=0
    LD_LIBRARY_PATH="$RBOX_GNU_LD_LIBRARY_PATH" "$gnu_shred" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    "$rbox" shred "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        printf 'FAIL shred /dev/full argv='; printf ' %q' "$@"
        printf ' status=%s/%s\n' "$gstatus" "$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full --help
compare_full --version
compare_full -n0 -z -s16 -

# O_APPEND is rejected for the GNU stdout operand before any overwrite pass.
append_case()
{
    local gs=0 rs=0
    LD_LIBRARY_PATH="$RBOX_GNU_LD_LIBRARY_PATH" "$gnu_shred" -n0 - >>"$root/append.gnu" 2>"$root/append.gnu.err" || gs=$?
    "$rbox" shred -n0 - >>"$root/append.rbox" 2>"$root/append.rbox.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/append.gnu" "$root/append.rbox" \
        && cmp -s "$root/append.gnu.err" "$root/append.rbox.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL shred append stdout GNU=%d Rbox=%d\n' "$gs" "$rs"
        diff -u "$root/append.gnu.err" "$root/append.rbox.err" || true
        fail=$((fail + 1))
    fi
}
append_case

# A FIFO needs a reader before shred can open it for writing; once open, both
# implementations reject the source-significant file type without blocking.
mkdir "$root/gnu-fifo" "$root/rbox-fifo"
mkfifo "$root/gnu-fifo/fifo" "$root/rbox-fifo/fifo"
fifo_run()
{
    local implementation=$1 directory=$2 stderr=$3 status_file=$4 applet=${5:-}
    (
        cd "$directory"
        cat fifo >/dev/null & reader=$!
        status=0
        if [[ -n $applet ]]; then
            "$implementation" "$applet" -n0 fifo >/dev/null 2>"$stderr" || status=$?
        else
            "$implementation" -n0 fifo >/dev/null 2>"$stderr" || status=$?
        fi
        wait "$reader"
        printf '%d\n' "$status" >"$status_file"
    )
}
fifo_run "$gnu_shred" "$root/gnu-fifo" "$root/fifo.gnu.err" "$root/fifo.gnu.status"
fifo_run "$rbox" "$root/rbox-fifo" "$root/fifo.rbox.err" "$root/fifo.rbox.status" shred
if cmp -s "$root/fifo.gnu.status" "$root/fifo.rbox.status" \
    && cmp -s "$root/fifo.gnu.err" "$root/fifo.rbox.err"; then
    pass=$((pass + 1))
else
    echo 'FAIL shred FIFO file type'
    diff -u "$root/fifo.gnu.err" "$root/fifo.rbox.err" || true
    fail=$((fail + 1))
fi

# Toybox's otherwise nonconflicting -o offset is available only in the
# explicit donor mode so the default command remains byte-compatible with GNU.
printf 'abcdefghijklmnop' >"$root/toybox.file"
cp "$root/toybox.file" "$root/rbox.file"
printf 'UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU' >"$root/legacy-random"
(cd "$root" && "$rbox" shred -o4 -n1 -z -x -s16 --random-source=legacy-random rbox.file \
    >"$root/legacy-default.out" 2>"$root/legacy-default.err") && legacy_default=0 || legacy_default=$?
if [[ $legacy_default == 1 ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
(cd "$root" && RBOX_LEGACY_SHRED=1 "$rbox" shred -o4 -n1 -z -x -s16 \
    --random-source=legacy-random rbox.file)
(cd "$root" && /root/upstream-work/toybox/toybox shred -o4 -n1 -z -x -s16 toybox.file)
if cmp -s "$root/rbox.file" "$root/toybox.file"; then
    pass=$((pass + 1))
else
    echo 'FAIL shred Toybox -o donor mode'
    fail=$((fail + 1))
fi

# Stable randomized combinations, always bounded and deterministic.
options=(-f -u -v -x -z -fu -vx -xz --force --remove=unlink --remove=wipe
    --remove=wipesync --verbose --exact --zero --iterations=0 --iterations=1
    --iterations=3 --size=0 --size=1 --size=13 --size=64
    --random-source=random --help --version --help=x --remove=none --unknown -q --)
targets=(a empty remove-me missing dir)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(--random-source=random -x -s64)
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#targets[@]}"; argv+=("${targets[$REPLY]}")
    run_case "${argv[@]}"
done

echo "GNU shred complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
