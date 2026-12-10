#!/usr/bin/env bash
# GNU Coreutils 9.11 dd operand/effect tests and seeded flag-combination fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
    echo "dd-complex: requires the apk.static chroot with proc unmounted" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
iterations=${RBOX_GNU_DD_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-dd.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf '0123456789abcdefghijklmnopqrstuvwxyz\nsecond line   \n' >"$fixture/in"
printf 'ABCDEFGHIJKLMNOPQRSTUVWXYZ\n' >"$fixture/upper"
printf 'abcdefghijklmnopqrstuvwxyz\n' >"$fixture/lower"
printf '000100020003xx' >"$fixture/records"
printf '\100\301\100\301\100\301\100\100' >"$fixture/ebcdic"
printf 'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX' >"$fixture/existing"
dd if=/dev/zero of="$fixture/aligned" bs=4096 count=1 status=none
ln -s in "$fixture/link"
pass=0 fail=0 cases=0
run_case()
{
    cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=dd RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" dd "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL dd case=%d argv=' "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
    fi
}
run_stdin()
{
    local input=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=dd RBOX_GNU_STDIN="$fixture/$input" \
        "$runner" dd "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL dd stdin=%q case=%d argv=' "$input" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
    fi
}

run_case --help; run_case --version; run_case --he; run_case --ver
run_case --unknown; run_case operand; run_case bs=0; run_case count=-1
run_case count=B; run_case count=1x; run_case count=1xx1
run_case count=0xbad; run_case count=1x0xbad; run_case cbs=0
run_case count=00x18446744073709551616 status=none
run_case count=0x18446744073709551616 status=none
run_case ibs=1KiB obs=1kB count=0 status=none
run_case bs=1MB count=0 status=none
run_case conv=unknown; run_case iflag=unknown; run_case oflag=unknown
run_case status=unknown; run_case oflag=fullblock
run_case conv=ascii,ebcdic; run_case conv=block,unblock cbs=4
run_case conv=lcase,ucase; run_case conv=excl,nocreat
run_case iflag=direct,nocache; run_case oflag=direct,nocache
run_case if=in of=out status=none
run_case if=in of=out bs=7 status=noxfer
run_case if=in of=out bs=1 count=1K status=noxfer
run_case if=in of=out bs=1000 count=1 status=noxfer
run_case if=in of=out ibs=3 obs=11 status=noxfer
run_case if=in of=out bs=4 ibs=1 obs=2 count=3 status=noxfer
run_case if=in of=out count=14B conv=swab status=noxfer
run_case if=in of=out count=14 iflag=count_bytes conv=swab status=noxfer
run_case if=in of=out skip=10 iflag=skip_bytes status=noxfer
run_case if=in of=out iseek=10B status=noxfer
run_case if=in of=out oseek=8B bs=5 count=2 status=noxfer
run_case if=in of=out seek=8 oflag=seek_bytes bs=5 count=2 status=noxfer
run_case if=in of=existing bs=2 seek=3 count=4 conv=notrunc status=noxfer
run_case if=in of=existing bs=2 seek=40 count=1 conv=notrunc status=noxfer
run_case if=in of=existing bs=2 seek=40 count=1 status=noxfer
run_case if=in of=existing oflag=append status=noxfer
run_case if=in of=existing oflag=append conv=notrunc status=noxfer
run_case if=in of=out conv=lcase status=noxfer
run_case if=in of=out conv=ucase status=noxfer
run_case if=in of=out conv=swab ibs=3 obs=5 status=noxfer
run_case if=in of=out conv=sync ibs=13 obs=9 status=noxfer
run_case if=records of=out conv=block cbs=4 ibs=3 obs=5 status=noxfer
run_case if=records of=out conv=unblock,sync cbs=4 ibs=4 obs=5 status=noxfer
run_case if=ebcdic of=out conv=ascii cbs=4 status=noxfer
run_case if=upper of=out conv=ebcdic cbs=8 status=noxfer
run_case if=upper of=out conv=ibm cbs=8 status=noxfer
run_case if=aligned of=out conv=sparse bs=512 status=noxfer
run_case if=aligned of=out conv=sparse bs=511 status=noxfer
run_case if=aligned of=out conv=fdatasync status=noxfer
run_case if=aligned of=out conv=fsync status=noxfer
run_case if=aligned of=out iflag=direct oflag=direct bs=512 status=noxfer
run_case if=in of=out iflag=direct oflag=direct bs=512 status=noxfer
run_case if=in of=out iflag=noatime,nofollow,noctty status=none
run_case if=in of=out iflag=nonblock oflag=nonblock status=none
run_case if=in of=out oflag=dsync status=none
run_case if=in of=out oflag=sync status=none
run_case if=dir iflag=directory count=0 status=none
run_case if=in iflag=directory count=0 status=none
run_case if=link iflag=nofollow count=0 status=none
run_case if=in of=out iflag=nocache oflag=nocache count=0 status=none
run_case iflag=direct conv=fdatasync count=0x1 oflag=direct conv=block \
    count=0 oflag=seek_bytes oseek=0 status=none
run_case if=aligned of=out iflag=nocache oflag=nocache bs=1M status=none
run_case if=in of=existing conv=excl count=0 status=none
run_case if=in of=missing conv=nocreat count=0 status=none
run_case if=/dev/null of=out count=0x1 seek=0x1 skip=0x1 status=none
run_case if=in of=out count=00x999999999999999999999999999999999 status=noxfer
run_case if=in if=upper of=out count=1 bs=1 status=noxfer
run_case if=in of=in bs=1 count=1 status=noxfer
run_case -- if=in of=out count=1 bs=1 status=noxfer
run_stdin in status=none
run_stdin in bs=3 ibs=1 obs=1 status=noxfer
run_stdin upper conv=lcase,swab ibs=7 obs=9 status=noxfer

state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
sizes=(1 2 3 4 5 7 8 11 16 31 64 512 1K 2kB)
convs=(notrunc sparse swab lcase ucase sync fdatasync fsync sparse,notrunc swab,lcase swab,ucase)
iflags=(fullblock nonblock noatime noctty nofollow direct count_bytes skip_bytes noatime,nofollow fullblock,noatime)
oflags=(append nonblock noatime noctty nofollow direct dsync sync seek_bytes append,dsync)
inputs=(in upper lower records aligned)
for ((round=0;round<iterations;round++)); do
    rand_below "${#sizes[@]}"; ibs=${sizes[$REPLY]}
    rand_below "${#sizes[@]}"; obs=${sizes[$REPLY]}
    rand_below "${#convs[@]}"; conv=${convs[$REPLY]}
    rand_below "${#iflags[@]}"; iflag=${iflags[$REPLY]}
    rand_below "${#oflags[@]}"; oflag=${oflags[$REPLY]}
    rand_below "${#inputs[@]}"; input=${inputs[$REPLY]}
    rand_below 8; count=$REPLY; rand_below 5; skip=$REPLY; rand_below 5; seek=$REPLY
    case $((round%4)) in
        0) run_case if="$input" of=out ibs="$ibs" obs="$obs" count="$count" conv="$conv" status=none ;;
        1) run_case if="$input" of=out bs="$ibs" count="$count" skip="$skip" conv="$conv" status=noxfer ;;
        2) run_case if="$input" of=out bs=512 count="$count" iflag="$iflag" status=none ;;
        3) run_case if="$input" of=existing bs=512 count="$count" seek="$seek" oflag="$oflag" conv=notrunc status=none ;;
    esac
done
printf 'dd complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
