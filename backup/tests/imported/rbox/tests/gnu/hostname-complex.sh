#!/usr/bin/env bash
# GNU Coreutils 9.11 hostname parser/behavior tests and seeded argv fuzzing.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "hostname-complex: chroot required" >&2; exit 2; }
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/hostname
unshare_bin=${RBOX_GNU_UNSHARE:-/tools/unshare}
iterations=${RBOX_GNU_HOSTNAME_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-hostname.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
native=$root/native-rbox
printf '#!/bin/bash\n_RBOX_TEST_NATIVE_COREUTILS=hostname exec %q "$@"\n' "$rbox" >"$native"
chmod +x "$native"
pass=0 fail=0 cases=0
run_case() {
    local environment=$1; shift; cases=$((cases + 1))
    local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" RBOX_GNU_RBOX="$native" "$runner" hostname "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL hostname case=%d environment=%s argv=' "$cases" "$environment"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
    fi
}

# A successful single NAME would call sethostname(2), so this suite exercises
# every query/parser path while deliberately avoiding host UTS mutation.
run_case default
run_case default --
run_case default --help
run_case default --h
run_case default --hel
run_case default --version
run_case default --v
run_case default --vers
run_case default -f
run_case default -x
run_case default -xy
run_case default --unknown
run_case default --help=x
run_case default --he=x
run_case default --version=x
run_case default --ver=x
run_case default one two
run_case default -- one two
run_case default first --help
run_case default first --version
run_case posix first --help
run_case posix first --version
run_case posix first -- second
run_case posix --help first
run_case posix -- one two
run_case default $'\xff' second
run_case posix $'\xff' second
long_name=$(printf '%4096s' '' | tr ' ' n)
run_case default "$long_name" second
many=()
for ((i=0; i<1024; i++)); do many+=("name-$i"); done
run_case default "${many[@]}"

# Query/help/version all pass through the pinned close_stdout handler.
for argument in query --help --version; do
    cases=$((cases + 1)); set +e
    if [[ $argument == query ]]; then
        LC_ALL=C "$gnu" >/dev/full 2>"$root/g.err"; gs=$?
        LC_ALL=C "$rbox" hostname >/dev/full 2>"$root/r.err"; rs=$?
    else
        LC_ALL=C "$gnu" "$argument" >/dev/full 2>"$root/g.err"; gs=$?
        LC_ALL=C "$rbox" hostname "$argument" >/dev/full 2>"$root/r.err"; rs=$?
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL hostname /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# A genuinely closed descriptor follows the same close_stdout error state as
# /dev/full but produces EBADF rather than ENOSPC.
for argument in query --help --version; do
    cases=$((cases + 1)); set +e
    if [[ $argument == query ]]; then
        (exec 1>&-; LC_ALL=C "$gnu") 2>"$root/g.err"; gs=$?
        (exec 1>&-; LC_ALL=C "$rbox" hostname) 2>"$root/r.err"; rs=$?
    else
        (exec 1>&-; LC_ALL=C "$gnu" "$argument") 2>"$root/g.err"; gs=$?
        (exec 1>&-; LC_ALL=C "$rbox" hostname "$argument") 2>"$root/r.err"; rs=$?
    fi
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL hostname closed-stdout=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# Exercise the NAME path in private UTS namespaces; no host UTS state changes.
printf '#!/bin/bash\n%q "$1"; status=$?; ((status == 0)) && %q; exit "$status"\n' \
    "$gnu" "$gnu" >"$root/gnu-set"
printf '#!/bin/bash\n%q hostname "$1"; status=$?; ((status == 0)) && %q hostname; exit "$status"\n' \
    "$rbox" "$rbox" >"$root/rbox-set"
chmod +x "$root/gnu-set" "$root/rbox-set"
for name in isolated-name '' 'name with spaces' \
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; do
    cases=$((cases + 1)); set +e
    "$unshare_bin" -Ur -u "$root/gnu-set" "$name" >"$root/g.out" 2>"$root/g.err"; gs=$?
    "$unshare_bin" -Ur -u "$root/rbox-set" "$name" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL hostname set NAME=%q status=%s/%s\n' "$name" "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" || true
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
options=(--help --version --h --v --hel --vers --help=x --he=x --version=x
    --ver=x --unknown -f -x -xy)
operands=(one two three '' --help --version)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; option_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    # Zero or at least two NAME operands keeps fuzzing safe.
    rand_below 4; operand_count=$REPLY
    if ((operand_count == 1)); then operand_count=2; fi
    for ((i=0; i<operand_count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    if ((round % 2)); then environment=posix; else environment=default; fi
    run_case "$environment" "${argv[@]}"
done
printf 'hostname complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
