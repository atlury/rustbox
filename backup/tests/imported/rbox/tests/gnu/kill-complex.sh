#!/usr/bin/env bash
# Signal-table, parser, controlled-process, and seeded GNU kill differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "kill-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_KILL:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/kill}
sleep_bin=${RBOX_GNU_SLEEP:-/usr/bin/sleep}
setsid_bin=${RBOX_GNU_SETSID:-/usr/bin/setsid}
iterations=${RBOX_GNU_KILL_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $rbox && -x $gnu && -x $sleep_bin && -x $setsid_bin \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-kill.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
printf '#!/bin/bash\nexec %q 30\n' "$sleep_bin" >"$root/session-sleep"
chmod +x "$root/session-sleep"
ln -s "$gnu" "$root/gnu-bin/kill"
common_path="$root/gnu-bin:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    set +e
    posix_assignment=()
    [[ ${case_posix:-0} == 1 ]] && posix_assignment=(POSIXLY_CORRECT=1)
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 "${posix_assignment[@]}" kill "$@" \
        >"$root/gnu.stdout" 2>"$root/gnu.stderr"
    gstatus=$?
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 "${posix_assignment[@]}" \
        _RBOX_TEST_NATIVE_COREUTILS=kill "$rbox" kill "$@" \
        >"$root/rbox.stdout" 2>"$root/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/gnu.stdout" "$root/rbox.stdout" \
        && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL kill case=$case_number argv=$(printf ' %q' "$@")"
        echo "status GNU=$gstatus Rbox=$rstatus"
        diff -u "$root/gnu.stdout" "$root/rbox.stdout" || true
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fail=$((fail + 1))
    fi
}

run_case_posix()
{
    case_posix=1 run_case "$@"
}

invoke_side()
{
    side=$1
    shift
    if [[ $side == gnu ]]; then
        env -i PATH="$common_path" LC_ALL=C TZ=UTC0 kill "$@"
    else
        env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
            _RBOX_TEST_NATIVE_COREUTILS=kill "$rbox" kill "$@"
    fi
}

wait_dead()
{
    pid=$1
    for ((attempt=0; attempt<100; attempt++)); do
        if ! builtin kill -0 "$pid" 2>/dev/null; then return 0; fi
        "$sleep_bin" 0.01
    done
    return 1
}

effect_side()
{
    side=$1 mode=$2 result=$3
    : >"$result.stdout"
    : >"$result.stderr"
    : >"$result.status"
    : >"$result.effect"
    case $mode in
        multi)
            "$sleep_bin" 30 & first=$!
            "$sleep_bin" 30 & second=$!
            set +e
            invoke_side "$side" -TERM "$first" "$second" >"$result.stdout" 2>"$result.stderr"
            echo $? >"$result.status"
            set -e
            if wait_dead "$first" && wait_dead "$second"; then echo dead >"$result.effect"; else echo alive >"$result.effect"; fi
            builtin kill -KILL "$first" "$second" 2>/dev/null || true
            wait "$first" "$second" 2>/dev/null || true
            ;;
        stop-cont)
            "$sleep_bin" 30 & child=$!
            set +e
            invoke_side "$side" -STOP "$child" >>"$result.stdout" 2>>"$result.stderr"; first_status=$?
            invoke_side "$side" -CONT "$child" >>"$result.stdout" 2>>"$result.stderr"; second_status=$?
            set -e
            printf '%d %d\n' "$first_status" "$second_status" >"$result.status"
            if builtin kill -0 "$child" 2>/dev/null; then echo alive >"$result.effect"; else echo dead >"$result.effect"; fi
            builtin kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
            ;;
        group)
            "$setsid_bin" "$root/session-sleep" & child=$!
            "$sleep_bin" 0.02
            set +e
            invoke_side "$side" -TERM -- "-$child" >"$result.stdout" 2>"$result.stderr"
            echo $? >"$result.status"
            set -e
            if wait_dead "$child"; then echo dead >"$result.effect"; else echo alive >"$result.effect"; fi
            builtin kill -KILL -- "-$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
            ;;
        *)
            "$sleep_bin" 30 & child=$!
            case $mode in
                term) argv=(-TERM "$child") ;;
                hup) argv=(-s HUP "$child") ;;
                usr1) argv=(--signal=USR1 "$child") ;;
                kill9) argv=(-9 "$child") ;;
                reserved32) argv=(-32 "$child") ;;
                numeric34) argv=(-34 "$child") ;;
                *) exit 2 ;;
            esac
            set +e
            invoke_side "$side" "${argv[@]}" >"$result.stdout" 2>"$result.stderr"
            echo $? >"$result.status"
            set -e
            if wait_dead "$child"; then echo dead >"$result.effect"; else echo alive >"$result.effect"; fi
            builtin kill -KILL "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
            ;;
    esac
}

run_effect()
{
    mode=$1
    case_number=$((case_number + 1))
    effect_side gnu "$mode" "$root/effect.gnu"
    effect_side rbox "$mode" "$root/effect.rbox"
    if cmp -s "$root/effect.gnu.stdout" "$root/effect.rbox.stdout" \
        && cmp -s "$root/effect.gnu.stderr" "$root/effect.rbox.stderr" \
        && cmp -s "$root/effect.gnu.status" "$root/effect.rbox.status" \
        && cmp -s "$root/effect.gnu.effect" "$root/effect.rbox.effect"; then
        pass=$((pass + 1))
    else
        echo "FAIL kill controlled-effect case=$case_number mode=$mode"
        for suffix in stdout stderr status effect; do
            diff -u "$root/effect.gnu.$suffix" "$root/effect.rbox.$suffix" || true
        done
        fail=$((fail + 1))
    fi
}

self=$$
run_case
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -s
run_case -n
run_case --signal
run_case --list=x
run_case --table=x
run_case -TERM
run_case -cont "$self"
run_case -l
run_case -t
run_case -L
run_case -t TERM HUP
run_case -l HUP TERM SIGTERM Cont cont 0 1 15 64 65 127 128 143 255 256 271
run_case -l RTMIN RTMIN+0 RTMIN+14 RTMAX RTMAX-0 RTMAX-14 SIGRTMIN+1 rtmax-1
run_case -l IOT CLD IO POLL EXIT
run_case -l INVALID TERM
run_case -t 0 31 32 33 34 35 49 50 64
run_case -l -1
run_case -l -1 0
run_case -l -l
run_case -l -t
run_case -t -s 1
run_case -s 1 -l
run_case -LT
run_case -l1
run_case -lTERM
run_case -0 "$self"
run_case -s0 "$self"
run_case -n0 "$self"
run_case --signal=0 "$self"
run_case "$self" --signal=0
run_case -0 no_pid 99999999 abc '' +1 ' 1' 2147483648 -2147483649
run_case -0 -2147483648
run_case -0 -1
run_case -0 0
run_case -0 99999999 -9
run_case_posix 99999999 -x
run_case_posix not-a-pid --help
run_case_posix 99999999 --version
run_case_posix -l TERM

# ARG_MAX/resource-pressure and byte-oriented parser cases. These stay in
# listing or signal-zero mode, so no ambient process can receive a signal.
printf -v long_signal '%4096s' ''
long_signal=${long_signal// /X}
run_case -l "$long_signal"
run_case -t "$long_signal" TERM
run_case -l $'SIG\xff' $'\xff' TERM
many_signals=()
for ((i=0; i<1024; i++)); do many_signals+=(TERM); done
run_case -l "${many_signals[@]}"

for argument in --help --version -l -t; do
    case_number=$((case_number + 1)); set +e
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 kill "$argument" \
        >/dev/full 2>"$root/gnu.stderr"; gstatus=$?
    env -i PATH="$common_path" LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=kill "$rbox" kill "$argument" \
        >/dev/full 2>"$root/rbox.stderr"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.stderr" "$root/rbox.stderr"; then
        pass=$((pass + 1))
    else
        echo "FAIL kill /dev/full case=$case_number argument=$argument status=$gstatus/$rstatus"
        diff -u "$root/gnu.stderr" "$root/rbox.stderr" || true
        fail=$((fail + 1))
    fi
done

for mode in term hup usr1 kill9 reserved32 numeric34 multi stop-cont group; do
    run_effect "$mode"
done

state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
signals=(EXIT HUP INT TERM SIGTERM Cont cont IOT CLD IO POLL 0 1 15 31 32 34 35 49 50 64 65 127 128 143 255 256 271 RTMIN RTMIN+1 RTMIN+14 RTMAX RTMAX-1 RTMAX-14 INVALID -1 '')
invalid=(--unknown --help=x --version=x --list=x --table=x -x -xy -LT -l1 -lTERM)
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 8
    kind=$REPLY
    case $kind in
        0|1)
            [[ $kind == 0 ]] && argv=(-l) || argv=(-t)
            rand_below 7; count=$REPLY
            for ((i=0; i<count; i++)); do rand_below "${#signals[@]}"; argv+=("${signals[$REPLY]}"); done
            ;;
        2)
            rand_below 2; [[ $REPLY == 0 ]] && option=--list || option=--table
            rand_below "${#signals[@]}"; argv=("$option" "${signals[$REPLY]}")
            ;;
        3)
            rand_below 5
            case $REPLY in 0) argv=(-0 "$self");; 1) argv=(-s0 "$self");; 2) argv=(-n 0 "$self");; 3) argv=(--signal=0 "$self");; *) argv=("$self" --signal 0);; esac
            ;;
        4)
            rand_below "${#invalid[@]}"; argv=("${invalid[$REPLY]}")
            ;;
        5) argv=(-l -t) ;;
        6)
            rand_below 2; [[ $REPLY == 0 ]] && argv=(--help) || argv=(--version)
            ;;
        *) argv=(-0 99999999 -9) ;;
    esac
    run_case "${argv[@]}"
done

echo "GNU kill complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
