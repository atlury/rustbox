#!/usr/bin/env bash
# GNU Coreutils 9.11 logname parser, login-source, and seeded differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ ${RBOX_GNU_ALLOW_HOST:-0} == 1 || -f /etc/apk/repositories ]] || {
    echo "logname-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_LOGNAME:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/logname}
iterations=${RBOX_GNU_LOGNAME_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
[[ -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-logname.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/results"
pass=0 fail=0 cases=0

invoke()
{
    binary=$1 posix=$2 login_environment=$3
    shift 3
    environment=(env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0)
    [[ $posix == 1 ]] && environment+=(POSIXLY_CORRECT=1)
    case $login_environment in
        forged) environment+=(LOGNAME=forged-login-name) ;;
        empty) environment+=(LOGNAME=) ;;
    esac
    "${environment[@]}" bash -c 'binary=$1; shift; exec -a logname "$binary" "$@"' \
        bash "$binary" "$@"
}

run_case()
{
    posix=$1 login_environment=$2
    shift 2
    cases=$((cases + 1))
    set +e
    invoke "$gnu" "$posix" "$login_environment" "$@" \
        </dev/null >"$root/results/gnu.stdout" 2>"$root/results/gnu.stderr"
    gstatus=$?
    invoke "$rbox" "$posix" "$login_environment" "$@" \
        </dev/null >"$root/results/rbox.stdout" 2>"$root/results/rbox.stderr"
    rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] \
        && cmp -s "$root/results/gnu.stdout" "$root/results/rbox.stdout" \
        && cmp -s "$root/results/gnu.stderr" "$root/results/rbox.stderr"; then
        pass=$((pass + 1))
    else
        printf 'FAIL logname case=%d posix=%s login-env=%s argv=' \
            "$cases" "$posix" "$login_environment"
        printf ' %q' "$@"
        printf '\nstatus GNU=%s Rbox=%s\n' "$gstatus" "$rstatus"
        diff -u "$root/results/gnu.stdout" "$root/results/rbox.stdout" || true
        diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
        fail=$((fail + 1))
    fi
}

run_case 0 unset
run_case 0 forged
run_case 0 empty
run_case 0 unset --
run_case 0 unset --help
run_case 0 unset --h
run_case 0 unset --he
run_case 0 unset --hel
run_case 0 unset --version
run_case 0 unset --v
run_case 0 unset --ve
run_case 0 unset --vers
run_case 0 unset --help=x
run_case 0 unset --h=x
run_case 0 unset --version=x
run_case 0 unset --v=x
run_case 0 unset --unknown
run_case 0 unset ---help
run_case 0 unset -
run_case 0 unset -x
run_case 0 unset -xy
run_case 0 unset operand
run_case 0 unset operand --help
run_case 0 unset operand --version
run_case 0 unset -- --
run_case 0 unset -- operand --help
run_case 0 unset ''
run_case 0 unset $'raw\xff'
run_case 0 forged operand --help
run_case 1 forged
run_case 1 unset --help
run_case 1 unset --version
run_case 1 unset operand --help
run_case 1 unset operand --version
run_case 1 unset -- --help
run_case 1 unset --help operand

long_operand=$(printf '%4096s' '' | tr ' ' x)
run_case 0 unset "$long_operand"
many=()
for ((index=0; index<1024; index++)); do many+=("operand-$index"); done
run_case 0 unset "${many[@]}"

# GNU's original gnulib test requires getlogin not to return LOGNAME. The
# differential above compares GNU and Rbox; this assertion also prevents two
# identical regressions from passing unnoticed.
cases=$((cases + 1))
set +e
invoke "$rbox" 0 forged </dev/null >"$root/results/forged.stdout" \
    2>"$root/results/forged.stderr"
forged_status=$?
set -e
if ! grep -Fxq 'forged-login-name' "$root/results/forged.stdout"; then
    pass=$((pass + 1))
else
    echo "FAIL logname accepted forged LOGNAME (status=$forged_status)"
    fail=$((fail + 1))
fi

for sink in full closed; do
    for argument in normal --help --version; do
        cases=$((cases + 1))
        set +e
        if [[ $sink == full ]]; then
            if [[ $argument == normal ]]; then
                invoke "$gnu" 0 forged >/dev/full 2>"$root/results/gnu.stderr"
                gstatus=$?
                invoke "$rbox" 0 forged >/dev/full 2>"$root/results/rbox.stderr"
                rstatus=$?
            else
                invoke "$gnu" 0 forged "$argument" >/dev/full 2>"$root/results/gnu.stderr"
                gstatus=$?
                invoke "$rbox" 0 forged "$argument" >/dev/full 2>"$root/results/rbox.stderr"
                rstatus=$?
            fi
        else
            if [[ $argument == normal ]]; then
                (exec 1>&-; invoke "$gnu" 0 forged) 2>"$root/results/gnu.stderr"
                gstatus=$?
                (exec 1>&-; invoke "$rbox" 0 forged) 2>"$root/results/rbox.stderr"
                rstatus=$?
            else
                (exec 1>&-; invoke "$gnu" 0 forged "$argument") 2>"$root/results/gnu.stderr"
                gstatus=$?
                (exec 1>&-; invoke "$rbox" 0 forged "$argument") 2>"$root/results/rbox.stderr"
                rstatus=$?
            fi
        fi
        set -e
        if [[ $gstatus == "$rstatus" ]] \
            && cmp -s "$root/results/gnu.stderr" "$root/results/rbox.stderr"; then
            pass=$((pass + 1))
        else
            echo "FAIL logname sink=$sink argument=$argument status=$gstatus/$rstatus"
            diff -u "$root/results/gnu.stderr" "$root/results/rbox.stderr" || true
            fail=$((fail + 1))
        fi
    done
done

state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
pool=(--help --version --h --v --he --ve --hel --vers --help=x --h=x
    --version=x --v=x --unknown ---help -x -xy - '' extra operand --)
for ((round=0; round<iterations; round++)); do
    argv=()
    rand_below 10
    count=$REPLY
    for ((index=0; index<count; index++)); do
        rand_below "${#pool[@]}"
        argv+=("${pool[$REPLY]}")
    done
    rand_below 2
    posix=$REPLY
    rand_below 3
    case $REPLY in
        0) login_environment=unset ;;
        1) login_environment=forged ;;
        *) login_environment=empty ;;
    esac
    run_case "$posix" "$login_environment" "${argv[@]}"
done

printf 'logname complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
