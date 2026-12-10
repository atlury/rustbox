#!/usr/bin/env bash
# GNU Coreutils 9.11 uptime parser, utmpx, clock, and argv differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_UPTIME:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/uptime}
iterations=${RBOX_GNU_UPTIME_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-uptime.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/uptime"
ln -s "$rbox" "$root/rbox"
candidate=$root/rbox
gnu_path="$root/gnu-bin:/usr/bin:/bin"

case $(uname -m) in
    x86_64|i?86) record_size=384; time_offset=340; time_width=4 ;;
    aarch64|riscv64) record_size=400; time_offset=344; time_width=8 ;;
    *) echo "uptime-complex: unsupported utmpx fixture ABI: $(uname -m)" >&2; exit 2 ;;
esac

write_u32_le() {
    local value=$1
    printf '\\%03o\\%03o\\%03o\\%03o' \
        "$((value & 255))" "$(((value >> 8) & 255))" \
        "$(((value >> 16) & 255))" "$(((value >> 24) & 255))"
}
write_integer() {
    local file=$1 offset=$2 value=$3 width=$4
    {
        printf '%b' "$(write_u32_le "$value")"
        if ((width == 8)); then dd if=/dev/zero bs=4 count=1 status=none; fi
    } | dd of="$file" bs=1 seek="$offset" conv=notrunc status=none
}
append_record() {
    local file=$1 type=$2 pid=$3 user=$4 timestamp=$5 record=$root/record
    dd if=/dev/zero of="$record" bs="$record_size" count=1 status=none
    write_integer "$record" 0 "$type" 4
    write_integer "$record" 4 "$pid" 4
    printf '%s' "$user" | dd of="$record" bs=1 seek=44 conv=notrunc status=none
    write_integer "$record" "$time_offset" "$timestamp" "$time_width"
    cat "$record" >>"$file"
}

: >"$root/empty"
printf malformed >"$root/malformed"
dd if=/dev/zero of="$root/zero-record" bs="$record_size" count=1 status=none
now=$(date +%s)
boot=$((now - 90061))
future=$((now + 3600))
: >"$root/boot"; append_record "$root/boot" 2 0 '' "$boot"
: >"$root/user"; append_record "$root/user" 7 0 alice "$now"
: >"$root/both"; append_record "$root/both" 2 0 '' "$boot"; append_record "$root/both" 7 0 alice "$now"
: >"$root/two-users"; append_record "$root/two-users" 2 0 '' "$boot"; append_record "$root/two-users" 7 0 alice "$now"; append_record "$root/two-users" 7 0 bob "$now"
: >"$root/future"; append_record "$root/future" 2 0 '' "$future"
: >"$root/zero-boot"; append_record "$root/zero-boot" 2 0 '' 0
: >"$root/last-boot"; append_record "$root/last-boot" 2 0 '' "$future"; append_record "$root/last-boot" 2 0 '' "$boot"
cp "$root/both" "$root/truncated"; printf tail >>"$root/truncated"
cp "$root/empty" "$root/space file"
cp "$root/empty" "$root/"$'line\nbreak'

pass=0 fail=0 case_number=0
normalize() {
    sed -E 's/^ [0-9]{2}:[0-9]{2}:[0-9]{2}  / <TIME>  /;
        s/up .*?,  ([0-9]+ users?)/up <ELAPSED>,  \1/;
        s/,  load average: -?[0-9]+\.[0-9]{2}, -?[0-9]+\.[0-9]{2}, -?[0-9]+\.[0-9]{2}$/,  load average: <LOAD>/' "$1" >"$2"
}
valid_live_output() {
    [[ ! -s $1 ]] && return 0
    [[ $(head -c 1 "$1") != ' ' ]] && return 0
    grep -Eq '^ [0-9]{2}:[0-9]{2}:[0-9]{2}  up (\?\?\?\? days \?\?:\?\?|([0-9]+ days? )? ?[0-9]+:[0-9]{2}),  [0-9]+ users?(,  load average: -?[0-9]+\.[0-9]{2}, -?[0-9]+\.[0-9]{2}, -?[0-9]+\.[0-9]{2})?$' "$1"
}
run_case_environment() {
    local environment=$1
    shift
    case_number=$((case_number + 1))
    set +e
    if [[ $environment == posix ]]; then
        env -i PATH="$gnu_path" LC_ALL=C TZ=UTC0 POSIXLY_CORRECT=1 uptime "$@" >"$root/go" 2>"$root/ge"
    else
        env -i PATH="$gnu_path" LC_ALL=C TZ=UTC0 uptime "$@" >"$root/go" 2>"$root/ge"
    fi
    gs=$?
    if [[ $environment == posix ]]; then
        env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 POSIXLY_CORRECT=1 _RBOX_TEST_NATIVE_COREUTILS=uptime "$candidate" uptime "$@" >"$root/ro" 2>"$root/re"
    else
        env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=uptime "$candidate" uptime "$@" >"$root/ro" 2>"$root/re"
    fi
    rs=$?
    set -e
    normalize "$root/go" "$root/gn"
    normalize "$root/ro" "$root/rn"
    if [[ $gs == "$rs" ]] && valid_live_output "$root/go" && valid_live_output "$root/ro" \
        && cmp -s "$root/gn" "$root/rn" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL uptime case=%d env=%s argv=' "$case_number" "$environment"
        printf ' %q' "$@"; printf ' status GNU=%d Rbox=%d\n' "$gs" "$rs"
        diff -u "$root/gn" "$root/rn" || true
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
run_case() { run_case_environment default "$@"; }
run_posix_case() { run_case_environment posix "$@"; }

run_case
run_case --help
run_case --version
run_case --h
run_case --he
run_case --v
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -p
run_case -s
run_case "$root/empty"
run_case "$root/malformed"
run_case "$root/zero-record"
run_case "$root/boot"
run_case "$root/user"
run_case "$root/both"
run_case "$root/two-users"
run_case "$root/future"
run_case "$root/zero-boot"
run_case "$root/last-boot"
run_case "$root/truncated"
run_case "$root/space file"
run_case "$root/"$'line\nbreak'
run_case /no/such
run_case /dev/null
run_case /proc/self/mem
run_case ''
run_case a b
run_case -- "$root/both"
run_case "$root/both" --help
run_case "$root/both" --version
run_posix_case "$root/both" --help
run_posix_case --help "$root/both"
run_posix_case "$root/both" --unknown
run_posix_case --version "$root/both"
run_posix_case - --help
run_posix_case b --

for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] || argv+=("$argument")
    set +e
    env -i PATH="$gnu_path" LC_ALL=C TZ=UTC0 uptime "${argv[@]}" >/dev/full 2>"$root/ge"; gs=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=uptime "$candidate" uptime "${argv[@]}" >/dev/full 2>"$root/re"; rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then pass=$((pass + 1)); else
        echo "FAIL uptime /dev/full=$argument status=$gs/$rs"
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
tokens=(--help --h --he --version --v --help=x --version=x --unknown ---help -x -p -s -- - ''
    "$root/empty" "$root/malformed" "$root/zero-record" "$root/boot" "$root/user"
    "$root/both" "$root/two-users" "$root/future" "$root/zero-boot" "$root/last-boot"
    "$root/truncated" "$root/space file" "$root/"$'line\nbreak' /no/such /dev/null a b)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#tokens[@]}"; argv+=("${tokens[$REPLY]}"); done
    rand_below 2
    if ((REPLY)); then run_posix_case "${argv[@]}"; else run_case "${argv[@]}"; fi
done

printf 'GNU uptime complex/fuzz: %d/%d passed (seed=%d random=%d)\n' "$pass" "$case_number" "$seed" "$iterations"
((fail == 0))
