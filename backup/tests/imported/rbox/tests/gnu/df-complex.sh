#!/bin/bash
# GNU Coreutils 9.11 df option grammar, table layouts, environment precedence,
# mount filtering, failure ordering, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u
[[ -f /etc/apk/repositories ]] || { echo "df-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }
[[ ! -e /proc/self/status ]] || { echo "df-complex: /proc must be unmounted for isolated tests" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/aarch64-unknown-linux-musl/release/rbox}
seed=${RBOX_GNU_SEED:-20260824}
iterations=${RBOX_GNU_FUZZ_CASES:-192}
root=$(mktemp -d /tmp/rbox-gnu-df-complex.XXXXXX) || exit 2
data=/mnt/rbox-gnu-df-data.$$
mkdir -p "$data" || exit 2
mount -t tmpfs -o size=16m,nr_inodes=4096 tmpfs "$data" || { rmdir "$data"; exit 77; }
cleanup() {
    rm -f /tmp/rbox-df-00000000-0000-0000-0000-000000000000
    rm -f /proc/self/mountinfo
    umount "$data"
    rmdir "$data"
    rm -rf "$root"
}
trap cleanup EXIT HUP INT TERM

# The isolated chroot deliberately has no procfs.  Supply both implementations
# with the same minimal Linux mountinfo view so the suite tests df semantics,
# rather than GNU's missing-mount-table diagnostic against Rbox's fallback.
device_numbers()
{
    local device=$1
    printf '%d:%d' \
        "$((((device >> 8) & 0xfff) | ((device >> 32) & ~0xfff)))" \
        "$(((device & 0xff) | ((device >> 12) & ~0xff)))"
}
data_device=$(stat -c %d "$data")
data_numbers=$(device_numbers "$data_device")
mkdir -p /proc/self
printf '2 0 %s / %s rw,nosuid,nodev - tmpfs tmpfs rw,size=16384k,nr_inodes=4096\n' \
    "$data_numbers" "$data" >/proc/self/mountinfo

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=df "$runner" df "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL df case=%d seed=%s argv=' "$case_number" "$seed"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=df RBOX_GNU_POSIXLY_CORRECT=1 \
        "$runner" df "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL df POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_env()
{
    local name=$1 value=$2 gs rs
    case_number=$((case_number + 1))
    env -i HOME=/tmp PATH=/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        "$name=$value" /opt/gnu/coreutils-9.11/bin/df "$data" >"$root/g.out" 2>"$root/g.err"; gs=$?
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 "$name=$value" \
        _RBOX_TEST_NATIVE_COREUTILS=df "$rbox" df "$data" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL df environment case=$case_number $name=$value"
        diff -u "$root/g.out" "$root/r.out" || :; diff -u "$root/g.err" "$root/r.err" || :
    fi
}
run_sync()
{
    local tracer=${RBOX_GNU_STRACE:-} loader=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-}
    local gs rs gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/df
    case_number=$((case_number + 1))
    [[ -x $tracer ]] || { echo "df-complex: RBOX_GNU_STRACE is required for safe sync injection" >&2; exit 2; }
    env LC_ALL=C TZ=UTC0 LD_LIBRARY_PATH="$loader" "$tracer" -qq \
        -e trace=sync -e inject=sync:retval=0 -o "$root/g.trace" \
        "$gnu" --sync "$data" >"$root/g.out" 2>"$root/g.err"; gs=$?
    env LC_ALL=C TZ=UTC0 LD_LIBRARY_PATH="$loader" _RBOX_TEST_NATIVE_COREUTILS=df \
        "$tracer" -qq -e trace=sync -e inject=sync:retval=0 -o "$root/r.trace" \
        "$rbox" df --sync "$data" >"$root/r.out" 2>"$root/r.err"; rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" &&
        cmp -s "$root/g.err" "$root/r.err" && cmp -s "$root/g.trace" "$root/r.trace"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL df safe sync case=$case_number"
        diff -u "$root/g.out" "$root/r.out" || :; diff -u "$root/g.err" "$root/r.err" || :
        diff -u "$root/g.trace" "$root/r.trace" || :
    fi
}
run_full()
{
    local gs rs gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/df
    case_number=$((case_number + 1))
    "$gnu" "$data" >/dev/full 2>"$root/g.err"; gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=df "$rbox" df "$data" >/dev/full 2>"$root/r.err"; rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL df /dev/full case=$case_number status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

# Public grammar, fixed and human block formats, every output field, totals,
# filtering, abbreviations, option ordering, live statvfs values, and errors.
run_case --help
run_case --version
run_case
run_case "$data"
run_case -P "$data"
run_case -h "$data"
run_case -H "$data"
run_case -i "$data"
run_case -T "$data"
run_case -a "$data"
run_case -l "$data"
run_case -v "$data"
run_case -m "$data"
run_case -F tmpfs "$data"
run_sync
run_case --no-sync "$data"
run_case --total "$data"
run_case -P --total "$data"
run_case -h --total "$data"
run_case -i --total "$data"
for size in 1 512 1000 1024 1536 2048 3072 1K 2k 2K 2KB 2kB 2KiB 3M 3MB 3MiB K KB KiB kB M MB MiB G GB GiB; do
    run_case -B "$size" "$data"
done
run_case -k "$data"
run_case -Ph "$data"
run_case -hP "$data"
run_case -Pi "$data"
run_case -PT "$data"
run_case --output "$data"
run_case --output=source "$data"
run_case --output=fstype "$data"
run_case --output=itotal,iused,iavail,ipcent "$data"
run_case --output=size,used,avail,pcent "$data"
run_case --output=file,target "$data"
run_case --output=source,fstype,itotal,iused,iavail,ipcent,size,used,avail,pcent,file,target "$data"
run_case --output=source --output=target "$data"
run_case --output --output "$data"
run_case --output --output=source,target "$data"
run_case --output=source,target --output "$data"
run_case --out=source,target "$data"
run_case --o=source,target "$data"
run_case -t tmpfs "$data"
run_case -t - "$data"
run_case -x tmpfs "$data"
run_case -x - "$data"
run_case -t tmpfs -t ext4 "$data"
run_case -x tmpfs -x ext4 "$data"
run_case -t tmpfs -x tmpfs "$data"
run_case "$data" "$data"
run_case "$data" /definitely-missing-rbox-df
run_case /definitely-missing-rbox-df
run_case -- "$data"
run_case --output=
run_case --output=bad "$data"
run_case --output=target,target "$data"
run_case -i --output "$data"
run_case -P --output "$data"
run_case -T --output "$data"
run_case -B0 "$data"
run_case -Bbogus "$data"
run_case --block-size
run_case --block-size=
run_case --sync=x
run_case --no-sync=x
run_case --total=x
run_case --help=x
run_case --version=x
run_case --s
run_case --unknown
run_case -Z
run_full
run_posix -P "$data"
run_posix -h "$data"
run_posix "$data" -h
run_posix "$data" --total
run_posix -P -B4K "$data"
for spec in 'DF_BLOCK_SIZE=3K' 'BLOCK_SIZE=4K' 'BLOCKSIZE=5K' \
            'BLOCK_SIZE=human-readable' 'BLOCK_SIZE=si' 'BLOCK_SIZE=K' \
            'DF_BLOCK_SIZE=bogus' 'BLOCK_SIZE=0'; do
    run_env "${spec%%=*}" "${spec#*=}"
done

# Pinned mountlist/filter_mount_list states that the unchanged LD_PRELOAD and
# loop-device tests cannot engage across a static syscall boundary here.
mkdir "$data/sub"
{
    printf '10 0 %s / %s rw - tmpfs pseudo rw\n' "$data_numbers" "$data"
    printf '11 0 %s / %s rw - tmpfs /real/device rw\n' "$data_numbers" "$data"
} >/proc/self/mountinfo
run_case --output=source,target
{
    printf '12 0 %s / %s rw - tmpfs /dev/same rw\n' "$data_numbers" "$data"
    printf '13 0 %s /sub %s/sub rw - tmpfs /dev/same rw\n' "$data_numbers" "$data"
} >/proc/self/mountinfo
run_case --output=source,target
{
    printf '14 0 %s / %s rw - proc proc rw\n' "$data_numbers" "$data"
    printf '15 0 %s / %s rw - tmpfs tmpfs rw\n' "$data_numbers" "$data"
} >/proc/self/mountinfo
run_case -t proc
run_case -a -t proc --output=source,fstype,size,used,avail,pcent,target
printf '16 0 %s / %s rw - nfs server:/share rw\n' \
    "$data_numbers" "$data" >/proc/self/mountinfo
run_case -l
printf '17 0 %s / %s rw - tmpfs source\\012line rw\n' \
    "$data_numbers" "$data" >/proc/self/mountinfo
run_case --output=source,target "$data"
uuid_source=/tmp/rbox-df-00000000-0000-0000-0000-000000000000
ln -s "$data" "$uuid_source"
printf '18 0 %s / %s rw - tmpfs %s rw\n' \
    "$data_numbers" "$data" "$uuid_source" >/proc/self/mountinfo
run_case --output=source,target
rm -f "$uuid_source"
printf '2 0 %s / %s rw,nosuid,nodev - tmpfs tmpfs rw,size=16384k,nr_inodes=4096\n' \
    "$data_numbers" "$data" >/proc/self/mountinfo

# Grammar-aware random flag combinations.  Sync is deterministic-only so a
# fuzz seed cannot repeatedly flush unrelated disks.
state=$((seed & 2147483647))
next_random() { state=$(((state * 1103515245 + 12345) & 2147483647)); }
flags=(-a -h -H -i -k -l -P -T -v --no-sync --total)
blocks=(-B1 -B512 -B1000 -B1K -B2K -B2KB -B2KiB -BK -BKiB --block-size=3M)
outputs=(--output --output=source,target --output=size,used,avail,pcent --output=file --output=bad)
types=(-t tmpfs -t ext4 -x tmpfs -x ext4)
invalid=(--unknown -Z -B0 --sync=x --output=target,target)
for ((iteration=0; iteration<iterations; iteration++)); do
    next_random; bits=$state; argv=()
    next_random; argv+=("${flags[state % ${#flags[@]}]}")
    ((bits & 1)) && { next_random; argv+=("${flags[state % ${#flags[@]}]}"); }
    ((bits & 2)) && { next_random; argv+=("${blocks[state % ${#blocks[@]}]}"); }
    ((bits & 4)) && { next_random; argv+=("${outputs[state % ${#outputs[@]}]}"); }
    ((bits & 8)) && { next_random; at=$((state % (${#types[@]} / 2) * 2)); argv+=("${types[at]}" "${types[at + 1]}"); }
    ((bits & 16)) && { next_random; argv+=("${invalid[state % ${#invalid[@]}]}"); }
    if ((bits & 32)); then argv+=(/definitely-missing-rbox-df); else argv+=("$data"); fi
    run_case "${argv[@]}"
done

echo "GNU df complex: $pass pass, $fail fail (seed $seed, $iterations randomized)"
((fail == 0))
