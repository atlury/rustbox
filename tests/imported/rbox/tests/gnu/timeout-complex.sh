#!/usr/bin/env bash
# GNU Coreutils 9.11 timeout parser, duration, signal, status, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_timeout=${RBOX_GNU_TIMEOUT:-/opt/gnu/coreutils-9.11/bin/timeout}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
iterations=${RBOX_GNU_TIMEOUT_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_timeout \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-timeout.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=timeout \
        "$gnu_timeout" 30s "$runner" timeout "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL timeout case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'
        sed -n '1,360p' "$root/result"; fail=$((fail + 1))
    fi
}

# Complete option grammar, long abbreviations, clusters, stopping, and errors.
run_case --help
run_case --version
run_case --fore 0 true
run_case --kill=.01 0 true
run_case --pres 0 true
run_case --sig=TERM 0 true
run_case --verb 0 true
run_case --vers
run_case --ver
run_case -f 0 true
run_case -p 0 true
run_case -v 0 true
run_case -fpv 0 true
run_case -k.01 0 true
run_case -k .01 0 true
run_case -sTERM 0 true
run_case -s TERM 0 true
run_case --foreground=x
run_case --preserve-status=x
run_case --verbose=x
run_case --help=x
run_case --version=x
run_case --kill-after
run_case --signal
run_case -k
run_case -s
run_case -x 0 true
run_case --unknown 0 true
run_case -- 0 true
run_case 0 --help
run_case 0 true -x
run_case
run_case 1

# GNU close_stdout promotes help/version output failures to timeout's internal
# failure status (125), rather than the ordinary Coreutils status 1.
run_output_failure()
{
    local option=$1 gnu_status rbox_status
    case_number=$((case_number + 1))
    set +e
    "$gnu_timeout" "$option" >/dev/full 2>"$root/gnu-full.err"
    gnu_status=$?
    _RBOX_TEST_NATIVE_COREUTILS=timeout "$rbox" timeout "$option" \
        >/dev/full 2>"$root/rbox-full.err"
    rbox_status=$?
    set -e
    if [[ $gnu_status == "$rbox_status" ]] &&
       cmp -s "$root/gnu-full.err" "$root/rbox-full.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL timeout stdout-full case=%d option=%s GNU=%d Rbox=%d\n' \
            "$case_number" "$option" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu-full.err" "$root/rbox-full.err" || true
    fi
}
run_output_failure --help
run_output_failure --version

# Floating grammar, suffixes, underflow, overflow, and invalid intervals.
for duration in 0 0s 0.0 .0 1e0 0.01 0.000000001 1e-10000 1s .001m .0001h .00001d 2.34e+5d 1e100 1e999; do
    run_case "$duration" true
done
for duration in '' invalid -1 ' -0.1' ' -1e-10000' NaN nan -NaN 42D 1ss 1e 0x 0x1p 1,2 s .; do
    run_case "$duration" true
    run_case -k "$duration" 0 true
done

# Every Linux signal spelling, SIG prefix, numeric and real-time forms.
signals=(0 HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM
    STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL
    PWR SYS IOT IO SIGTERM term RTMIN RTMIN+1 RTMAX RTMAX-1 1 9 15 64 143 255)
for signal in "${signals[@]}"; do run_case -s "$signal" 0 true; done
for signal in invalid SIG 65 999 -1 RTMIN-1 RTMAX+1 RTMIN+999; do run_case -s "$signal" 0 true; done

# Exit propagation, exec diagnostics, actual expiry, preservation and escalation.
run_case 1 true
run_case 1 false
run_case 1 sh -c 'exit 2'
run_case 1 sh -c 'exit 125'
run_case 1 sh -c 'kill -ABRT $$'
run_case 1 no_such_timeout_command
run_case 1 .
run_case .01 sleep .1
run_case -p .01 sleep .1
run_case -f .01 sleep .1
run_case -sINT .01 sleep .1
run_case -sKILL .01 sleep .1
run_case -f -sKILL .01 sleep .1
run_case -s0 -k.02 .01 sleep .1
run_case -f -s0 -k.02 .01 sleep .1
run_case -v -s0 -k.02 .01 sleep .1
run_case --verbose .01 sleep .1
run_case -k0 .01 sleep .03

# A user-selected termination signal must be caught even when inherited as
# ignored, then propagated to the monitored process immediately.
mkdir "$root/gnu-bin" "$root/rbox-bin"
ln -s "$gnu_timeout" "$root/gnu-bin/timeout"
ln -s "$rbox" "$root/rbox-bin/timeout"
probe_external_signal()
{
    local binary=$1 prefix=$2 pid status
    (
        trap '' PIPE
        "$binary" -v -s PIPE -k .05 .5 sleep 1 \
            >"$root/$prefix.stdout" 2>"$root/$prefix.stderr" &
        pid=$!
        sleep .1
        kill -PIPE "$pid"
        status=0
        wait "$pid" || status=$?
        printf '%s\n' "$status" >"$root/$prefix.status"
    )
}
probe_external_signal "$root/gnu-bin/timeout" gnu-external
probe_external_signal "$root/rbox-bin/timeout" rbox-external
if cmp -s "$root/gnu-external.status" "$root/rbox-external.status" &&
   cmp -s "$root/gnu-external.stdout" "$root/rbox-external.stdout" &&
   cmp -s "$root/gnu-external.stderr" "$root/rbox-external.stderr"; then
    pass=$((pass + 1))
else
    echo 'FAIL timeout inherited ignored signal propagation'
    for prefix in gnu-external rbox-external; do
        printf '%s status=' "$prefix"; cat "$root/$prefix.status"
        sed -n '1,40p' "$root/$prefix.stderr"
    done
    fail=$((fail + 1))
fi

# Stable randomized option combinations always retain a bounded escalation.
options=(-f -p -v -fp -fv -pv -fpv -k.01 -k .01 -sTERM -s TERM -sINT -s INT
    -sHUP -s HUP -sUSR1 -s USR1 -sKILL -s KILL -s0 -s 0 --foreground
    --preserve-status --verbose --kill-after=.01 --kill-after .01
    --signal=TERM --signal TERM --signal=0 --signal 0 --fore --pres --verb
    --help --version --ver --help=x --unknown -x --)
commands=(true false sleep sh no_such_timeout_command .)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=(-k.02)
    rand_below 6; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below "${#commands[@]}"; command=${commands[$REPLY]}
    case $command in
        sleep) durations=(.001 .005 .01 1e-10000 .0001m);;
        *) durations=(0 1 0s invalid -1 1ss);;
    esac
    rand_below "${#durations[@]}"; duration=${durations[$REPLY]}
    argv+=("$duration" "$command")
    case $command in sleep) argv+=(.1);; sh) argv+=(-c 'exit 3');; esac
    run_case "${argv[@]}"
done
echo "GNU timeout complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
