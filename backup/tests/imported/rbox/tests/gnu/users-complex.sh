#!/usr/bin/env bash
# GNU Coreutils 9.11 users parser, utmpx, ordering, PID, and argv suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_USERS:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/users}
iterations=${RBOX_GNU_USERS_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-users.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/users"
ln -s "$rbox" "$root/rbox"
candidate=$root/rbox
gnu_path="$root/gnu-bin:/usr/bin:/bin"

case $(uname -m) in
    x86_64|i?86) record_size=384 ;;
    aarch64|riscv64) record_size=400 ;;
    *) echo "users-complex: unsupported utmpx fixture ABI: $(uname -m)" >&2; exit 2 ;;
esac

write_u32_le() {
    local value=$1
    printf '\\%03o\\%03o\\%03o\\%03o' \
        "$((value & 255))" "$(((value >> 8) & 255))" \
        "$(((value >> 16) & 255))" "$(((value >> 24) & 255))"
}
write_integer() {
    local file=$1 offset=$2 value=$3
    printf '%b' "$(write_u32_le "$value")" |
        dd of="$file" bs=1 seek="$offset" conv=notrunc status=none
}
append_record() {
    local file=$1 type=$2 pid=$3 user=$4 suffix=${5-} record=$root/record
    dd if=/dev/zero of="$record" bs="$record_size" count=1 status=none
    write_integer "$record" 0 "$type"
    write_integer "$record" 4 "$pid"
    printf '%s' "$user" | dd of="$record" bs=1 seek=44 conv=notrunc status=none
    if [[ -n $suffix ]]; then
        printf '%b' "$suffix" | dd of="$record" bs=1 seek=48 conv=notrunc status=none
    fi
    cat "$record" >>"$file"
}

: >"$root/empty"
printf malformed >"$root/malformed"
dd if=/dev/zero of="$root/zero-record" bs="$record_size" count=1 status=none
: >"$root/mixed"
append_record "$root/mixed" 7 2147483647 'zoe   '
append_record "$root/mixed" 7 0 alice
append_record "$root/mixed" 7 0 alice
append_record "$root/mixed" 7 0 '   '
append_record "$root/mixed" 8 0 ignored
append_record "$root/mixed" 6 0 login
append_record "$root/mixed" 7 0 ''
append_record "$root/mixed" 7 0 bob '\152\165\156\153'
append_record "$root/mixed" 7 0 0123456789abcdef0123456789abcdef
printf partial >>"$root/mixed"
: >"$root/pids"
append_record "$root/pids" 7 "$$" live
append_record "$root/pids" 7 2147483647 stale
: >"$root/high"
append_record "$root/high" 7 0 z
append_record "$root/high" 7 0 A
append_record "$root/high" 7 0 $'\377x'
cp "$root/mixed" "$root/space file"
cp "$root/mixed" "$root/"$'line\nbreak'

pass=0 fail=0 case_number=0
run_case_environment() {
    local environment=$1
    shift
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        env -i PATH="$gnu_path" LC_ALL=C POSIXLY_CORRECT=1 users "$@" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=users "$candidate" users "$@" >"$root/ro" 2>"$root/re"
        rs=$?
    else
        env -i PATH="$gnu_path" LC_ALL=C users "$@" >"$root/go" 2>"$root/ge"
        gs=$?
        env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=users "$candidate" users "$@" >"$root/ro" 2>"$root/re"
        rs=$?
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL users case=%d env=%s argv=' "$case_number" "$environment"
        printf ' %q' "$@"; printf ' status GNU=%d Rbox=%d\n' "$gs" "$rs"
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
run_case() { run_case_environment default "$@"; }
run_posix_case() { run_case_environment posix "$@"; }

run_case
run_case "$root/mixed"
run_case "$root/empty"
run_case "$root/malformed"
run_case "$root/zero-record"
run_case "$root/pids"
run_case "$root/high"
run_case "$root/space file"
run_case "$root/"$'line\nbreak'
run_case /no/such
run_case /dev/null
run_case /proc/self/mem
run_case ''
run_case one two
run_case -- "$root/mixed"
run_case -- --help
run_case "$root/mixed" --help
run_case "$root/mixed" --version
run_case --help
run_case --h
run_case --he
run_case --version
run_case --v
run_case --help=x
run_case --h=x
run_case --version=x
run_case --v=x
run_case --unknown
run_case ---help
run_case -x
run_case -xy
run_case -
run_posix_case "$root/mixed" --help
run_posix_case "$root/mixed" --
run_posix_case -- "$root/mixed"
run_posix_case --help "$root/mixed"
run_posix_case b --

for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] && argv+=("$root/mixed") || argv+=("$argument")
    set +e
    env -i PATH="$gnu_path" LC_ALL=C users "${argv[@]}" >/dev/full 2>"$root/ge"; gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=users "$candidate" users "${argv[@]}" >/dev/full 2>"$root/re"; rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL users /dev/full=%s status=%d/%d\n' "$argument" "$gs" "$rs"
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --h --he --version --v --help=x --h=x --version=x --v=x --unknown
    ---help -x -xy -- - '' "$root/mixed" "$root/empty" "$root/malformed"
    "$root/zero-record" "$root/pids" "$root/high" "$root/space file"
    "$root/"$'line\nbreak' /no/such /dev/null /proc/self/mem one two $'a\nb' $'a\tb' "a'b" 'a\b')
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2
    if ((REPLY)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

printf 'GNU users complex/fuzz: %d/%d passed (seed=%d random=%d)\n' "$pass" "$case_number" "$seed" "$iterations"
((fail == 0))
