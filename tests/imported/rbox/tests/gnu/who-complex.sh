#!/usr/bin/env bash
# GNU Coreutils 9.11 who option, operand, utmpx-record, output, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "who-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=/opt/gnu/coreutils-9.11/bin/who
iterations=${RBOX_GNU_WHO_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-who.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
: >"$fixture/empty"
printf 'not an integral utmpx record\n' >"$fixture/partial"
dd if=/dev/zero of="$fixture/records" bs=400 count=9 2>/dev/null
put() { local offset=$1; shift; printf '%b' "$*" | dd of="$fixture/records" bs=1 seek="$offset" conv=notrunc 2>/dev/null; }
# glibc's Linux struct utmpx ABI is 400 bytes on the pinned aarch64 oracle:
# type@0, pid@4, line@8, id@40, user@44, host@76, exit@332, tv_sec@344.
put 0 '\2\0'; put 344 '\200\103\155\070'                    # BOOT_TIME, 2000-01-01
put 400 '\7\0'; put 404 '\071\060'; put 408 'tag pts/9'; put 440 'p9'
put 444 'alice   '; put 476 '127.0.0.1:0'; put 744 '\200\103\155\070'
put 800 '\1\0'; put 804 '\065\116'; put 1144 '\201\103\155\070' # RUN_LVL: N -> 5
put 1200 '\3\0'; put 1544 '\202\103\155\070'                # NEW_TIME
put 1600 '\5\0'; put 1604 '\322\004'; put 1608 '/dev/null'; put 1640 'i1'; put 1944 '\203\103\155\070'
put 2000 '\6\0'; put 2004 '\057\011'; put 2008 'ttyLOGIN'; put 2040 'l2'; put 2344 '\204\103\155\070'
put 2400 '\10\0'; put 2404 '\134\021'; put 2408 'ttyDEAD'; put 2440 'd3'; put 2732 '\17\0\13\0'; put 2744 '\205\103\155\070'
put 2800 '\7\0'; put 2804 '\1\0'; put 2808 '/dev/null'; put 2840 'n4'; put 2844 'bob'; put 3144 '\206\103\155\070'
put 3200 '\4\0'; put 3544 '\207\103\155\070'                # OLD_TIME is intentionally ignored
printf 'payload' >"$fixture/space name"
printf 'payload' >"$fixture/line
name"
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1)); local status=0
    local -a environment=(RBOX_GNU_NATIVE=who RBOX_GNU_FIXTURE="$fixture")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" who "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        status=$?; printf 'FAIL who case=%d status=%d argv=' "$case_number" "$status"; printf ' %q' "$@"; printf '\n'
        sed -n '1,420p' "$root/result"; fail=$((fail + 1))
    fi
    unset case_posix
}

# Every documented short option, clusters, repetitions, stopping, and errors.
run_case
for option in -a -b -d -H -l -m -p -q -r -s -t -T -u -w; do
    run_case "$option" empty
done
for option in -abdlmpqrstuwHT -TH -qH -Hq -mq -qm -aa -HH -ss -TT -ww \
    -aHq -sadu -udsa -bdlprtu -Tuw -x -ax -xa -abc -; do
    run_case "$option" empty
done
run_case -- empty
run_case -- -a
run_case -H -- -a
run_case -q -- -a

# GNU getopt_long permits every unique prefix. `message` and `mesg` share the
# same option value, so their common --m/--me/--mes prefixes are also valid.
long_options=(all boot count dead heading login lookup message mesg process runlevel short time users writable help version)
for name in "${long_options[@]}"; do
    for ((length=1; length<=${#name}; length++)); do
        run_case "--${name:0:length}" empty
    done
    run_case "--$name=x" empty
done
for option in --unknown ---help --x --he --h --l --lo --r --s --t --w; do
    run_case "$option" empty
done

# Headings expose every output-column interaction even though Alpine musl's
# utmpx accessor is deliberately a no-op. Quick mode takes precedence over
# headings and all record-selection flags, just as GNU who.c does.
for option in -H -HT -Hu -Hd -Hl -Hr -Ha -Hs -Hsu -Hdu -HTu -HaT -Hq -qH \
    -mq -qm -mH -Hm -aq -qa -qT -qu -qd -ql -qr; do
    run_case "$option" empty
done

# Operand arity, permutation, POSIX stopping, unusual bytes, and musl's exact
# explicit-FILE behavior (nonexistent, directory, partial, or populated files
# all yield an empty utmp stream without an error).
run_case empty
run_case records
run_case partial
run_case missing
run_case dir
run_case 'space name'
run_case $'line\nname'
run_case ''
run_case -H missing
run_case -q missing
run_case -a records
run_case -q records
for option in -a -b -d -l -p -q -r -t -u -T -H -Ha -Hdu -sau --lookup -aT; do
    run_case "$option" records
done
run_case am i
run_case mom likes
run_case one two three
run_case -H one two three
run_case empty -H
run_case empty -q
run_case empty -a
case_posix=1 run_case empty -H
case_posix=1 run_case empty -q
case_posix=1 run_case empty -a
case_posix=1 run_case one two -H
case_posix=1 run_case -H one two
case_posix=1 run_case -q one two

# On musl, C.UTF-8 changes character handling but LC_TIME resolves to C. This
# catches locale-name guesses that would incorrectly select GNU's hard-locale
# ISO date format instead of the C-locale abbreviated-month format.
locale_case()
{
    case_number=$((case_number + 1)); local gs=0 rs=0
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C.UTF-8 TZ=UTC0 \
        "$gnu" "$@" >"$root/g" 2>"$root/ge" || gs=$?
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C.UTF-8 TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=who "$rbox" who "$@" \
        >"$root/r" 2>"$root/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g" "$root/r" && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL who locale=C.UTF-8 case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'
        diff -u "$root/g" "$root/r" || true; diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
locale_case -b
locale_case -a
locale_case -H -a

# The pinned main registers close_stdout before parsing. Exercise data,
# headings, quick output, help, and version against the real ENOSPC device.
output_case()
{
    case_number=$((case_number + 1)); local gs=0 rs=0
    (cd "$fixture" && env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        "$gnu" "$@" >/dev/full) 2>"$root/ge" || gs=$?
    (cd "$fixture" && env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=who "$rbox" who "$@" >/dev/full) \
        2>"$root/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        printf 'FAIL who output=/dev/full case=%d GNU=%d Rbox=%d argv=' "$case_number" "$gs" "$rs"; printf ' %q' "$@"; printf '\n'
        diff -u "$root/ge" "$root/re" || true
        fail=$((fail + 1))
    fi
}
output_case -a records
output_case -H empty
output_case -q records
output_case --help
output_case --version

# Seeded arbitrary repetitions, conflicts, option permutation, terminators,
# invalid spellings, and 0/1/2/3+ operand interactions.
options=(-a -b -d -H -l -m -p -q -r -s -t -T -u -w -abdlmpqrstuwHT
    -qH -mq -aT -ud -x -ax --all --boot --count --dead --heading
    --login --lookup --message --mesg --process --runlevel --short --time
    --users --writable --a --b --c --d --hea --log --loo --m --mes
    --p --r --s --t --u --w --help --version --he --h --help=x
    --version=x --unknown ---help --)
operands=(empty records partial missing dir '' - -a --help 'space name'
    $'line\nname' one two three)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(); rand_below 10; token_count=$REPLY
    for ((index=0; index<token_count; index++)); do
        rand_below 4
        if ((REPLY == 0)); then rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
        else rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); fi
    done
    rand_below 3; ((REPLY == 0)) && case_posix=1
    run_case "${argv[@]}"
done

echo "GNU who complex: $pass pass, $fail fail (seed=$seed, fuzz=$iterations)"
((fail == 0))
