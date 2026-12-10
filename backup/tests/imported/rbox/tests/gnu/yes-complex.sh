#!/usr/bin/env bash
# GNU Coreutils 9.11 yes parser, buffer, output, and seeded argv differentials.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_YES:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/yes}
iterations=${RBOX_GNU_YES_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-yes.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/yes"
ln -s "$rbox" "$root/rbox"
candidate=$root/rbox
gnu_path="$root/gnu-bin:/usr/bin:/bin"
pass=0 fail=0 case_number=0

run_case_environment() {
    local environment=$1 bytes=$2
    shift 2
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        env -i PATH="$gnu_path" LC_ALL=C POSIXLY_CORRECT=1 yes "$@" 2>"$root/ge" |
            head -c "$bytes" >"$root/go"
        gs=${PIPESTATUS[0]}
        env -i PATH=/usr/bin:/bin LC_ALL=C POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=yes "$candidate" yes "$@" 2>"$root/re" |
            head -c "$bytes" >"$root/ro"
        rs=${PIPESTATUS[0]}
    else
        env -i PATH="$gnu_path" LC_ALL=C yes "$@" 2>"$root/ge" |
            head -c "$bytes" >"$root/go"
        gs=${PIPESTATUS[0]}
        env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=yes "$candidate" yes "$@" 2>"$root/re" |
            head -c "$bytes" >"$root/ro"
        rs=${PIPESTATUS[0]}
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL yes case=%d env=%s bytes=%d argv=' "$case_number" "$environment" "$bytes"
        printf ' %q' "$@"; printf ' status GNU=%d Rbox=%d\n' "$gs" "$rs"
        cmp -l "$root/go" "$root/ro" | head -20 || true
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
run_case() { run_case_environment default "$@"; }
run_posix_case() { run_case_environment posix "$@"; }

run_case 65536
run_case 65536 ''
run_case 65536 y
run_case 65536 a b c
run_case 65536 a '' 'c d'
run_case 65536 $'a\nb' c
run_case 65536 -
run_case 65536 -- --help -x
run_case 65536 operand -- --help
run_case 4096 operand --help
run_case 4096 operand --unknown
run_posix_case 65536 operand --help
run_posix_case 65536 operand --unknown
run_posix_case 65536 operand -- --help
run_posix_case 65536 -- operand --help
run_posix_case 65536 b --

for option in --help --hel --he --h --version --vers --ver --v --help=x --h=x --version=x --v=x --unknown ---help -x -xy; do
    run_case 65536 "$option"
done

for size in 1 1999 4095 4096 8191 8192 16383 16384; do
    value=$(printf "%${size}s" '')
    run_case 65536 "$value"
done

many=()
for ((index=1; index<=100; index++)); do many+=("$index"); done
run_case 65536 "${many[@]}"
many=()
for ((index=1; index<=4000; index++)); do many+=("$index"); done
run_case 65536 "${many[@]}"

# Retain uutils' long odd line, non-UTF-8 Unix argv, and >1 MiB joined-line
# regressions. The latter specifically guards against broker-pipe deadlock.
long_odd=$(printf 'abcdef%.0s' {1..14000})
run_case 65536 "$long_odd"
run_case 65536 $'\277\377\356' bar
long_word=$(printf 'a%.0s' {1..60000})
many=()
for ((index=1; index<=20; index++)); do many+=("$long_word"); done
run_case 65536 "${many[@]}"

for argument in normal large --help --version; do
    case $argument in
        normal) argv=(x) ;;
        large) argv=("$(printf '%16384s' '')") ;;
        *) argv=("$argument") ;;
    esac
    set +e
    env -i PATH="$gnu_path" LC_ALL=C yes "${argv[@]}" >/dev/full 2>"$root/ge"; gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=yes "$candidate" yes "${argv[@]}" >/dev/full 2>"$root/re"; rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL yes /dev/full=%s status=%d/%d\n' "$argument" "$gs" "$rs"
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
done

set +e
timeout .1 "$gnu" >/dev/null 2>"$root/ge"; gs=$?
env _RBOX_TEST_NATIVE_COREUTILS=yes timeout .1 "$candidate" yes >/dev/null 2>"$root/re"; rs=$?
set -e
case_number=$((case_number + 1))
if [[ $gs == "$rs" && $gs == 124 ]] && cmp -s "$root/ge" "$root/re"; then
    pass=$((pass + 1))
else
    printf 'FAIL yes non-pipe status=%d/%d\n' "$gs" "$rs"
    fail=$((fail + 1))
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --version --hel --vers --he --ver --h --v --help=x --version=x
    --h=x --v=x --unknown ---help -x -xy -- - '' y yes 'a b' $'a\nb')
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; posix=$REPLY
    rand_below 2; if ((REPLY)); then bytes=4096; else bytes=65536; fi
    if ((posix)); then run_posix_case "$bytes" "${argv[@]}"; else run_case "$bytes" "${argv[@]}"; fi
done

printf 'GNU yes complex/fuzz: %d/%d passed (seed=%d random=%d)\n' "$pass" "$case_number" "$seed" "$iterations"
((fail == 0))
