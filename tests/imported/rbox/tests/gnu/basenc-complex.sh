#!/usr/bin/env bash
# GNU Coreutils 9.11 base32/base64/basenc parser, codec, and I/O differentials.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
iterations=${RBOX_GNU_BASENC_FUZZ_ITERATIONS:-600}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-basenc.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/bin"
for applet in base32 base64 basenc; do
    [[ -x $gnu_prefix/bin/$applet ]] || exit 2
    ln -s "$rbox" "$root/bin/$applet"
done

pass=0 fail=0 case_number=0
: >"$root/empty"
printf 'hello world\0\377\n' >"$root/mixed"
for ((byte=0; byte<256; byte++)); do
    printf "\\$(printf '%03o' "$byte")" >>"$root/all-bytes"
done

run_case_environment() {
    local environment=$1 applet=$2 input=$3
    shift 3
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        env -i PATH=/usr/bin:/bin LC_ALL=C POSIXLY_CORRECT=1 \
            bash -c 'exec -a "$1" "$2" "${@:3}"' sh "$applet" "$gnu_prefix/bin/$applet" "$@" \
            <"$input" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C POSIXLY_CORRECT=1 \
            _RBOX_TEST_NATIVE_COREUTILS="$applet" "$root/bin/$applet" "$@" \
            <"$input" >"$root/ro" 2>"$root/re"
        rs=$?
    else
        env -i PATH=/usr/bin:/bin LC_ALL=C \
            bash -c 'exec -a "$1" "$2" "${@:3}"' sh "$applet" "$gnu_prefix/bin/$applet" "$@" \
            <"$input" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS="$applet" \
            "$root/bin/$applet" "$@" <"$input" >"$root/ro" 2>"$root/re"
        rs=$?
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL case=%d env=%s applet=%s argv=' "$case_number" "$environment" "$applet"
        printf ' %q' "$@"; printf ' status GNU=%d Rbox=%d\n' "$gs" "$rs"
        cmp -l "$root/go" "$root/ro" | head -20 || true
        diff -u "$root/ge" "$root/re" || true
    fi
}
run_case() { run_case_environment default "$@"; }
run_posix_case() { run_case_environment posix "$@"; }

for applet in base32 base64; do
    for input in "$root/empty" "$root/mixed" "$root/all-bytes"; do
        run_case "$applet" "$input"
        run_case "$applet" "$input" -w0
        run_case "$applet" "$input" --wrap=1
        run_case "$applet" "$input" --wrap 5
    done
    for option in --help --hel --version --vers --unknown -x -w -w-1 -w0x0 --wrap=+8; do
        run_case "$applet" "$root/empty" "$option"
    done
    run_case "$applet" "$root/empty" one two
    run_case "$applet" "$root/empty" one --decode
    run_posix_case "$applet" "$root/empty" one --decode
    run_posix_case "$applet" "$root/empty" one -- --decode
done

encodings=(--base64 --base64url --base58 --base32 --base32hex --base16 --base2msbf --base2lsbf --z85)
for encoding in "${encodings[@]}"; do
    for input in "$root/empty" "$root/mixed" "$root/all-bytes"; do
        run_case basenc "$input" "$encoding"
        run_case basenc "$input" "$encoding" -w0
        run_case basenc "$input" -i "$encoding" --wrap=7
    done
done
for option in --help --hel --version --vers --unknown --base --base6 --base3 --base2 --z; do
    run_case basenc "$root/empty" "$option"
done
run_case basenc "$root/empty"
run_case basenc "$root/empty" --base64 one two
run_case basenc "$root/empty" one --base64
run_posix_case basenc "$root/empty" one --base64

printf 'MTIzNA==MTIzNA' >"$root/encoded"
run_case base64 "$root/encoded" -d
run_case basenc "$root/encoded" --base64 -d
printf 'QWI=\nQQ' >"$root/encoded"
run_case base64 "$root/encoded" -d
run_case basenc "$root/encoded" --base64 -d
printf 'IFBA====\nIE' >"$root/encoded"
run_case base32 "$root/encoded" -d
run_case basenc "$root/encoded" --base32 -d
printf 'VA/c8A+vSg==' >"$root/encoded"
run_case basenc "$root/encoded" --base64url -d
for invalid in 0 O I l '2NEpo7TZRRrLZSi2U '; do
    printf '%s' "$invalid" >"$root/encoded"
    run_case basenc "$root/encoded" --base58 -d
    run_case basenc "$root/encoded" --base58 -di
done
printf '2NEpo7TZRRrLZSi2U\0' >"$root/encoded"
run_case basenc "$root/encoded" --base58 -d
run_case basenc "$root/encoded" --base58 -di

for size in 1 2 3 4 5 39 40 41 30719 30720 30721 32768 65537 1048577; do
    head -c "$size" /dev/zero | tr '\0' 'a' >"$root/block"
    run_case base64 "$root/block"
    run_case base32 "$root/block" -w0
    run_case basenc "$root/block" --base16 --wrap=79
    run_case basenc "$root/block" --base2lsbf -w0
done

# File ownership, unusual names, stdin marker, and output-failure transitions.
mkdir "$root/files"
printf 'file payload' >"$root/files/-odd name"
non_utf8_file=$root/files/$'non-utf8-\xff'
printf 'raw path payload' >"$non_utf8_file"
for applet in base32 base64; do
    run_case "$applet" "$root/empty" -- "$root/files/-odd name"
    run_case "$applet" "$root/empty" -- "$non_utf8_file"
    run_case "$applet" "$root/mixed" -
    run_case "$applet" "$root/empty" "$root/files"
done
run_case basenc "$root/empty" --base64 -- "$root/files/-odd name"
run_case basenc "$root/empty" --base64 -- "$non_utf8_file"
run_case basenc "$root/empty" --base64 "$root/files"

for applet in base32 base64 basenc; do
    args=()
    [[ $applet == basenc ]] && args=(--base64)
    for mode in encode decode help version; do
        case $mode in
            encode) argv=("${args[@]}") ;;
            decode) argv=("${args[@]}" -d) ;;
            help) argv=(--help) ;;
            version) argv=(--version) ;;
        esac
        set +e
        printf x | env -i PATH=/usr/bin:/bin LC_ALL=C \
            bash -c 'exec -a "$1" "$2" "${@:3}"' sh "$applet" "$gnu_prefix/bin/$applet" "${argv[@]}" \
            >/dev/full 2>"$root/ge"; gs=$?
        printf x | env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS="$applet" \
            "$root/bin/$applet" "${argv[@]}" >/dev/full 2>"$root/re"; rs=$?
        set -e
        case_number=$((case_number + 1))
        if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1))
            printf 'FAIL /dev/full applet=%s mode=%s status=%d/%d\n' "$applet" "$mode" "$gs" "$rs"
            diff -u "$root/ge" "$root/re" || true
        fi
    done
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
common=(-d -i -di -id -w0 -w1 -w76 --decode --ignore-garbage --wrap=0 --wrap=13 -- --unknown '')
applets=(base32 base64 basenc)
inputs=("$root/empty" "$root/mixed" "$root/all-bytes")
for ((round=0; round<iterations; round++)); do
    rand_below 3; applet=${applets[$REPLY]}
    argv=()
    if [[ $applet == basenc ]]; then rand_below "${#encodings[@]}"; argv+=("${encodings[$REPLY]}"); fi
    rand_below 4; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#common[@]}"; argv+=("${common[$REPLY]}")
    done
    rand_below 3; input=${inputs[$REPLY]}
    rand_below 2; if ((REPLY)); then
        run_posix_case "$applet" "$input" "${argv[@]}"
    else
        run_case "$applet" "$input" "${argv[@]}"
    fi
done

printf 'GNU base encoding complex/fuzz: %d/%d passed (seed=%d random=%d)\n' \
    "$pass" "$case_number" "$seed" "$iterations"
((fail == 0))
