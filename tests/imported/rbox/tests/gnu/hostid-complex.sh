#!/usr/bin/env bash
# GNU Coreutils 9.11 hostid parser, gethostid state, and argv differentials.
# Copyright (C) 1997-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/usr/bin:/bin
[[ -f /etc/apk/repositories ]] || { echo "hostid-complex: isolated chroot required" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=$prefix/bin/hostid
iterations=${RBOX_GNU_HOSTID_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-hostid.XXXXXX)

save_path() {
    local path=$1 name=$2
    if [[ -e $path || -L $path ]]; then
        "$prefix/bin/cp" -a "$path" "$root/$name.saved"
        : >"$root/$name.existed"
    fi
}
save_path /etc/hostid hostid
save_path /etc/hosts hosts
save_path /etc/nsswitch.conf nsswitch
cleanup() {
    "$prefix/bin/rm" -rf /etc/hostid /etc/hosts /etc/nsswitch.conf
    for name in hostid hosts nsswitch; do
        [[ -f $root/$name.existed ]] && "$prefix/bin/cp" -a "$root/$name.saved" "/etc/$name"
    done
    "$prefix/bin/rm" -rf "$root"
}
trap cleanup EXIT HUP INT TERM
"$prefix/bin/printf" 'hosts: files\n' >/etc/nsswitch.conf

pass=0 fail=0 cases=0
run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" hostid "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL hostid case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; echo; sed -n '1,140p' "$root/result"
    fi
}

run_case 0
run_case 0 --
run_case 0 -
run_case 0 ''
run_case 0 operand
run_case 0 -- operand
run_case 0 -- --help
run_case 0 operand --help
run_case 0 operand --version
run_case 0 --help
run_case 0 --h
run_case 0 --he
run_case 0 --hel
run_case 0 --version
run_case 0 --v
run_case 0 --ve
run_case 0 --ver
run_case 0 --vers
run_case 0 --help=x
run_case 0 --h=x
run_case 0 --version=x
run_case 0 --v=x
run_case 0 --unknown
run_case 0 ---help
run_case 0 -x
run_case 0 -xy
run_case 0 $'a\nb'
run_case 0 $'a\tb'
run_case 0 "a'b"
run_case 0 'a\b'
run_case 0 $'\xff'
printf -v large_operand '%65536s' ''
large_operand=${large_operand// /x}
run_case 0 "$large_operand"
many_operands=()
for ((index=0; index<1024; index++)); do many_operands+=(x); done
run_case 0 "${many_operands[@]}"
run_case 1 operand --help
run_case 1 operand --version
run_case 1 operand --
run_case 1 -- operand
run_case 1 --help operand
run_case 1

set_state() {
    local mode=$1 hosts=$2
    "$prefix/bin/rm" -rf /etc/hostid
    case $mode in
        four) "$prefix/bin/printf" '\x12\x34\x56\x78' >/etc/hostid ;;
        long) "$prefix/bin/printf" '\x12\x34\x56\x78ignored' >/etc/hostid ;;
        empty) : >/etc/hostid ;;
        short) "$prefix/bin/printf" '\x12\x34\x56' >/etc/hostid ;;
        missing) ;;
        directory) mkdir /etc/hostid ;;
    esac
    "$prefix/bin/printf" '%b' "$hosts" >/etc/hosts
}

state_case() {
    local label=$1 mode=$2 hosts=$3
    set_state "$mode" "$hosts"
    set +e
    env -i LC_ALL=C TZ=UTC0 "$gnu" >"$root/g.state" 2>"$root/g.state.err"; local gs=$?
    env -i LC_ALL=C TZ=UTC0 "$rbox" hostid >"$root/r.state" 2>"$root/r.state.err"; local rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.state" "$root/r.state" \
        && cmp -s "$root/g.state.err" "$root/r.state.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL hostid state=$label status=$gs/$rs"
        diff -u "$root/g.state" "$root/r.state" || true
        diff -u "$root/g.state.err" "$root/r.state.err" || true
    fi
}

state_case file-four four '192.0.2.9 rbox-hostid\n'
state_case file-long long '192.0.2.9 rbox-hostid\n'
state_case file-empty empty '192.0.2.9 rbox-hostid\n'
state_case file-short short '192.0.2.9 rbox-hostid\n'
state_case file-missing missing '192.0.2.9 rbox-hostid\n'
state_case alias-case missing $'2001:db8::1 rbox-hostid\n192.0.2.11 canonical RBOX-HOSTID alias # tail\n'
state_case no-match missing '192.0.2.9 elsewhere\n'
state_case file-directory directory '192.0.2.9 rbox-hostid\n'

set_state missing '192.0.2.9 rbox-hostid\n'
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/hostid"
for destination in full closed; do
    for argument in normal --help --version; do
        argv=(); [[ $argument == normal ]] || argv+=("$argument")
        set +e
        if [[ $destination == full ]]; then
            env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C hostid "${argv[@]}" \
                >/dev/full 2>"$root/g.err"; gs=$?
            env -i LC_ALL=C "$rbox" hostid "${argv[@]}" \
                >/dev/full 2>"$root/r.err"; rs=$?
        else
            env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C hostid "${argv[@]}" \
                1>&- 2>"$root/g.err"; gs=$?
            env -i LC_ALL=C "$rbox" hostid "${argv[@]}" \
                1>&- 2>"$root/r.err"; rs=$?
        fi
        set -e; cases=$((cases + 1))
        if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
            pass=$((pass + 1))
        else
            fail=$((fail + 1)); echo "FAIL hostid $destination=$argument status=$gs/$rs"
            diff -u "$root/g.err" "$root/r.err" || true
        fi
    done
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --h --he --hel --version --v --ve --ver --vers --help=x
    --version=x --unknown ---help -x -xy - '' extra --)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 9; count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done

printf 'hostid complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
