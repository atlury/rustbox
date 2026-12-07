#!/usr/bin/env bash
# GNU Coreutils 9.11 env option, split-string, signal, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "env-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/aarch64-unknown-linux-musl/release/rbox}
iterations=${RBOX_GNU_ENV_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-env.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/subdir" "$fixture/not-command"
printf '#!/bin/sh\nprintf "argv0=<%%s>\\n" "$0"\nshift 0\ni=0\nfor arg do printf "arg[%%s]=<%%s>\\n" "$i" "$arg"; i=$((i+1)); done\nprintf "A=<%%s> B=<%%s>\\n" "${A-}" "${B-}"\n' >"$fixture/showargs"
chmod 755 "$fixture/showargs"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=env RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
        "$runner" env "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL env case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_full()
{
    local label=$1 gs rs gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/env
    shift
    case_number=$((case_number + 1))
    set +e
    "$gnu" "$@" >/dev/full 2>"$root/g.err"; gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=env "$rbox" env "$@" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL env /dev/full $label case=$case_number status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

# Complete option table, unique abbreviations, attached/separate arguments,
# stop-at-first-operand parsing, terminal options, and exact diagnostics.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --help=x
run_case --version=x
run_case --unknown
run_case --i
run_case --ignore
run_case --block
run_case --default
run_case --list
run_case -q
run_case -u
run_case -a
run_case -C
run_case -S
run_case --unset
run_case --argv0
run_case --chdir
run_case --split-string
run_case --null=x
run_case --debug=x
run_case --ignore-environment=x
run_case --list-signal-handling=x
run_full help --help
run_full version --version
run_full environment -i A=B
run_case -- argv --help
run_case A=1 --help
run_case /bin/true --help
run_case '-i /bin/true'
run_case $'-i /bin/true\t'

# Environment cleaning, assignment/unset ordering, NUL output, argv0, chdir,
# command status mapping, and commands whose operands begin with '-'.
run_case
run_case -
run_case -i
run_case -0
run_case -i -0
run_case -i A=1 B=two
run_case -i A=1 A=two
run_case -i '=empty-name'
run_case -u USER
run_case -uUSER
run_case --unset=USER
run_case -u USER -i A=one
run_case -i -u USER A=one
run_case -i A=one B=two /usr/bin/env
run_case -i A=one ./showargs x y
run_case -a zero ./showargs x y
run_case --argv0=zero ./showargs x
run_case -a '' ./showargs
run_case -C subdir /bin/pwd
run_case --chdir=subdir /bin/pwd
run_case -C missing /bin/true
run_case -C not-command /bin/true
run_case --null /bin/true
run_case --chdir=subdir
run_case --argv0=zero
run_case missing-command
run_case not-command
run_case 'missing command'
run_case -i PATH=/usr/bin:/bin /bin/true
run_case -i PATH= missing-command

# GNU -S grammar: quote state, whitespace, comments, escapes, separators,
# termination, environment expansion, recursive option scanning, and errors.
run_case -S '-i A=one B=two /usr/bin/env'
run_case --split-string='-i A=one ./showargs x y'
run_case -S $'-i\tA=one\n./showargs\ty'
run_case -S '-i A="two words" ./showargs "x y"'
run_case -S "-i A='two words' ./showargs 'x y'"
run_case -S '-i A=one\_B=two\_./showargs\_x'
run_case -S '-i A="one\_two" ./showargs'
run_case -S '-i A=one # ignored /bin/false'
run_case -S '-i A=one\#two ./showargs'
run_case -S '-i A=one\nline ./showargs'
run_case -S '-i A=${USER} ./showargs'
run_case -vS '-i A=${USER} ./showargs x'
run_case -vS '-i A=${ABSENT} ./showargs'
run_case -v -S '-i A=one ./showargs' y
run_case -S '-v -i A=one ./showargs x'
run_case -S '-i -S "A=one ./showargs x"'
run_case -S '\c/bin/false'
run_case -S 'A=one\c /bin/false'
run_case -S ''
run_case -S '   '
run_case -S '"" ./showargs'
run_case -S "'' ./showargs"
run_case -S '\q'
run_case -S 'abc\'
run_case -S '"unterminated'
run_case -S "'unterminated"
run_case -S '"a\c"'
run_case -S '$USER'
run_case -S '${1BAD}'
run_case -S '${USER'

# Signal names/numbers/lists, optional empty values, conflicting actions,
# masks, reporting, all-signals forms, and debug traces.
run_case --ignore-signal=PIPE /bin/true
run_case --ignore-signal=SIGPIPE /bin/true
run_case --ignore-signal=13 /bin/true
run_case --ignore-signal=PIPE,TERM /bin/true
run_case --ignore-signal=,PIPE,,TERM, /bin/true
run_case --ignore-signal=,,, /bin/true
run_case --ignore-signal= /bin/true
run_case --default-signal=PIPE /bin/true
run_case --block-signal=TERM /bin/true
run_case --block-signal=TERM,USR1 /bin/true
run_case --block-signal=,TERM,,USR1, /bin/true
run_case --block-signal= --list-signal-handling /bin/true
run_case --ignore-signal=PIPE --list-signal-handling /bin/true
run_case --block-signal=TERM --list-signal-handling /bin/true
run_case --ignore-signal=PIPE --block-signal=PIPE --list-signal-handling /bin/true
run_case --block-signal=PIPE --default-signal=PIPE --list-signal-handling /bin/true
run_case --ignore-signal=RTMIN --default-signal=RTMIN /bin/true
run_case -v --ignore-signal=RTMIN /bin/true
run_case -v --ignore-signal=34 /bin/true
run_case -v --ignore-signal=35 /bin/true
run_case -v --ignore-signal=RTMAX /bin/true
run_case -v --block-signal=RTMIN --list-signal-handling /bin/true
run_case --ignore-signal=NOPE /bin/true
run_case --ignore-signal=0 /bin/true
run_case --block-signal=EXIT /bin/true
run_case --block-signal=32 /bin/true
run_case --default-signal=32 /bin/true
run_case --block-signal=999 /bin/true
run_case -v --ignore-signal=PIPE --block-signal=TERM /bin/true
run_case -vi A=one ./showargs x
run_case -v -u USER A=one ./showargs
run_case -v -C subdir /bin/pwd
run_case -v -a zero ./showargs x

# Stable randomized repeated/conflicting option and operand combinations.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
options=(-i -0 -v -iv -vi -i0 -uUSER -u USER -a zero -C subdir
    -S '-i A=one ./showargs x' --ignore-environment --null --debug
    --unset=USER --argv0=zero --chdir=subdir
    '--split-string=-i A=one ./showargs x'
    --ignore-signal=PIPE --ignore-signal= --default-signal=PIPE
    --block-signal=TERM --list-signal-handling --ignore --block
    --help --version --help=x --unknown -q --)
operands=(A=one B=two /bin/true ./showargs x y missing-command '')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 6; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 4; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    run_case "${argv[@]}"
done

echo "GNU env complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
