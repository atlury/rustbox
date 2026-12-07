#!/usr/bin/env bash
# GNU Coreutils 9.11 standalone digest option grammar and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
iterations=${RBOX_GNU_DIGEST_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
fixture=$(mktemp -d /tmp/rbox-gnu-digest-complex.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
read -r -a commands <<<"${RBOX_GNU_DIGEST_COMMANDS:-md5sum sha1sum sha224sum sha256sum sha384sum sha512sum}"
printf 'alpha\nbeta\n' >"$fixture/a"; : >"$fixture/empty"; printf xyz >"$fixture/b"; mkdir "$fixture/dir"
printf slash >"$fixture/back\\slash"; newline=$'line\nname'; printf newline >"$fixture/$newline"
for command in "${commands[@]}"; do
    (cd "$fixture" && "$prefix/$command" a >"$command-list")
    cp "$fixture/$command-list" "$fixture/$command-mixed"; printf 'junk\n' >>"$fixture/$command-mixed"
    printf 'junk\n' >"$fixture/$command-bad"
done
pass=0 fail=0 case_number=0
run_case() {
    local command=$1; shift; case_number=$((case_number + 1))
    local -a environment=(RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE="$command" RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/a")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" "$command" "$@" >"$fixture/log" 2>&1; then pass=$((pass + 1)); else
        local status=$?; fail=$((fail + 1)); printf 'FAIL %s case=%d status=%d seed=%s argv=' "$command" "$case_number" "$status" "$seed"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
    unset case_posix
}

for command in "${commands[@]}"; do
    # Every short option, cluster, repetition, invalid cluster, operand
    # permutation, option terminator, and POSIXLY_CORRECT stopping case.
    for args in '' '-b' '-c' '-t' '-w' '-z' '-bc' '-bt' '-cw' '-cz' '-ww' '-zz' \
        '-bctwz' '-x' '-bx' '-xb' '-- a' 'a -b' 'a --tag' 'a b' '-c' '-w a'; do
        read -r -a words <<<"$args"; run_case "$command" "${words[@]}"
    done
    case_posix=1; run_case "$command" a -b
    case_posix=1; run_case "$command" -b a --tag

    # Every documented long name and every prefix, including --t ambiguity.
    longs=(binary check tag text warn zero ignore-missing quiet status strict help version)
    for name in "${longs[@]}"; do
        for ((n=1; n<=${#name}; n++)); do run_case "$command" "--${name:0:n}"; done
        run_case "$command" "--$name=x"
    done
    for args in '--check --tag md5sum-list' '--check --zero md5sum-list' \
        '--check --binary md5sum-list' '--check --text md5sum-list' '--tag --text a' \
        '--quiet a' '--status a' '--strict a' '--warn a' '--ignore-missing a' \
        '--unknown' '---help'; do
        read -r -a words <<<"$args"; run_case "$command" "${words[@]}"
    done
    run_case "$command" a empty; run_case "$command" -b a; run_case "$command" -t a
    run_case "$command" --tag a; run_case "$command" -z "$newline"; run_case "$command" 'back\slash'
    run_case "$command" -c "$command-list"; run_case "$command" -cw "$command-mixed"
    run_case "$command" -c --strict "$command-mixed"; run_case "$command" -c "$command-bad"
    run_case "$command" -c --status "$command-list"; run_case "$command" -c --ignore-missing "$command-list"
done

# cksum.c registers close_stdout for every standalone digest frontend.
# Exercise reversed, tagged, verification, help, and version output states.
output_case()
{
    local command=$1; shift; case_number=$((case_number + 1)); local gs=0 rs=0
    (cd "$fixture" && "$prefix/$command" "$@" >/dev/full) 2>"$fixture/ge" || gs=$?
    (cd "$fixture" && _RBOX_TEST_NATIVE_COREUTILS="$command" "$rbox" "$command" "$@" \
        >/dev/full) 2>"$fixture/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$fixture/ge" "$fixture/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL %s output=/dev/full GNU=%d Rbox=%d argv=' "$command" "$gs" "$rs"; printf ' %q' "$@"; printf '\n'
        diff -u "$fixture/ge" "$fixture/re" || true
    fi
}
for command in "${commands[@]}"; do
    output_case "$command" a
    output_case "$command" --tag a
    output_case "$command" -c "$command-list"
    output_case "$command" --help
    output_case "$command" --version
done

# An independent deterministic stream for each command. All flag families,
# prefixes, invalid arguments, conflicts, odd operands, and orderings occur.
command_index=0
for command in "${commands[@]}"; do
    state=$(((seed ^ ((command_index + 1) * 2654435761)) & 2147483647)); command_index=$((command_index + 1))
    rand() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$state; }
    options=(-b -c -t -w -z -bc -bt -cw -cz --binary --check --tag --text --warn --zero
        --ignore-missing --quiet --status --strict --b --c --i --q --s --st --t --w --z
        --help --version --help=x --version=x --binary=x --unknown -x -xy --)
    operands=(a b empty missing dir "$command-list" "$command-mixed" "$command-bad" - '' '-b' '--check' '--help')
    for ((iteration=1; iteration<=iterations; iteration++)); do
        argv=(); rand; count=$((REPLY % 9)); for ((j=0;j<count;j++)); do rand; argv+=("${options[REPLY % ${#options[@]}]}"); done
        rand; count=$((REPLY % 4)); for ((j=0;j<count;j++)); do rand; argv+=("${operands[REPLY % ${#operands[@]}]}"); done
        rand; if ((REPLY % 2)); then for ((j=${#argv[@]}-1;j>0;j--)); do rand; k=$((REPLY%(j+1))); tmp=${argv[j]}; argv[j]=${argv[k]}; argv[k]=$tmp; done; fi
        ((iteration % 2 == 0)) && case_posix=1
        run_case "$command" "${argv[@]}"
    done
done

echo "GNU digest sums complex: $pass pass, $fail fail (seed=$seed)"
((fail == 0))
