#!/usr/bin/env bash
# GNU Coreutils 9.11 sort option/behavior tests and seeded flag fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
iterations=${RBOX_GNU_SORT_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-sort.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"
printf 'z 10\na 2\na 01\nB 3\na~ 4\na10 5\na2 6\n' >"$fixture/plain"
printf '%s\n' 1e2 -0 2e1 nan -inf inf 3.14 -9.2 0 >"$fixture/float"
printf '%s\n' 1Q 1R 1Y 1Z 1E 1P 1T 1G 1M 1K 02 1 Y -1k -1M -1G -1T -1P -1E -1Z -1Y -1Q -1R >"$fixture/human"
printf '%s\n' DEC JAN foo Mar aug APR >"$fixture/month"
printf '%s\n' a2 a10 a1 'a~' a a01 . .. .a file.tar.gz file.tar.xz >"$fixture/version"
printf 'a\0c\0b\0A\0' >"$fixture/nul"
printf '0123456789abcdef' >"$fixture/random-seed"
printf 'plain\0version\0' >"$fixture/names"
printf 'a\nc\ne\n' >"$fixture/sorted1"
printf 'b\nd\nf\n' >"$fixture/sorted2"
printf 'b' >"$fixture/incomplete1"
printf 'a\n' >"$fixture/incomplete2"
printf 'b\t2\na\t1\n' >"$fixture/tabs"
seq -w 2000 | tac >"$fixture/big"
for n in $(seq -w 1 18); do printf '%s\n' "$n" >"$fixture/merge-$n"; done
cat >"$fixture/compressor" <<'EOF'
#!/bin/sh
if [ "${1-}" = -d ]; then touch decompressed; else touch compressed; fi
tr 41 14
EOF
chmod +x "$fixture/compressor"
pass=0 fail=0 cases=0
run_case()
{
    cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_RBOX="$rbox" \
        RBOX_GNU_NATIVE=sort RBOX_GNU_FIXTURE="$fixture" \
        "$runner" sort "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL sort case=%d argv=' "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
    fi
}
run_stdin()
{
    local input=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_RBOX="$rbox" \
        RBOX_GNU_NATIVE=sort RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_STDIN="$fixture/$input" \
        "$runner" sort "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL sort stdin=%q case=%d argv=' "$input" "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
    fi
}
run_tree()
{
    cases=$((cases + 1))
    if RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_RBOX="$rbox" \
        RBOX_GNU_NATIVE=sort RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" sort "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL sort tree case=%d argv=' "$cases"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
    fi
}

run_case --help; run_case --version; run_case --he; run_case --ver; run_case --unknown
run_case plain; run_case -r plain; run_case --reverse --stable plain
run_case -bdfi plain; run_case --ignore-leading-blanks --dictionary-order --ignore-case plain
run_case -n -k2,2 plain; run_case --numeric-sort --key=2,2 plain
run_case -g float; run_case --general-numeric-sort float
run_case -h human; run_case --human-numeric-sort human
run_case -M month; run_case --month-sort month
run_case -V version; run_case --sort=version version
run_case -R --random-source=random-seed plain
run_case --sort=random --random-source=random-seed plain
run_case -t' ' -k2,2n -k1,1r plain
run_case --field-separator=' ' --key=2,2n --key=1,1r plain
run_case -u -f plain; run_case --unique --ignore-case plain
run_case -s -f plain; run_case -c version; run_case -C version
run_case --check=quiet version; run_case --check=silent version
run_case --check=diagnose-first plain; run_case -cu plain
run_case -z -r nul; run_case --zero-terminated --ignore-case nul
run_case --parallel=1 --batch-size=2 -S1K -T/tmp plain
run_tree --compress-program=./compressor -S1k big
run_case -S0% plain
run_case --files0-from=names; run_case --files0-from=- plain
run_case -m --batch-size=4 sorted1 sorted2
merge_inputs=(); for n in $(seq -w 1 18); do merge_inputs+=("merge-$n"); done
run_case -m --batch-size=4 "${merge_inputs[@]}"
run_case incomplete1 incomplete2
run_tree -o output plain; run_tree -ooutput plain
run_tree -S1K -o big big
run_stdin tabs --debug -k1,1
run_stdin nul --debug -z -k1,1
run_stdin plain -o /dev/full
run_case +1 -3 plain; run_case -t' ' +1.0 -1.2 plain; run_case +0.1n plain
run_case -y0 plain; run_case -y 100 plain
run_case --sort=foo; run_case --check=bad; run_case --parallel=0
run_case --batch-size=0; run_case --batch-size=-1; run_case --buffer-size=x
run_case --stable=x; run_case --help=x; run_case -k0; run_case -k1.0
run_case -k2.; run_case -k2,; run_case -t; run_case -txx
run_case -nV; run_case -in; run_case -cC; run_case -c -o out
run_case --debug -k1,1 plain; run_case --debug -k1,1 -k2,2n plain

state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
modes=('' -n -g -h -M -V '-R --random-source=random-seed')
inputs=(plain plain float human month version plain)
for ((round=0; round<iterations; round++)); do
    rand_below "${#modes[@]}"; choice=$REPLY
    read -r -a argv <<<"${modes[$choice]}"
    input=${inputs[$choice]}
    rand_below 2; ((REPLY)) && argv+=(-r)
    rand_below 3; ((REPLY == 0)) && argv+=(-s)
    rand_below 4; ((REPLY == 0)) && argv+=(-u)
    rand_below 2; ((REPLY)) && argv+=(-f)
    if ((choice == 0 || choice >= 5)); then
        rand_below 4; ((REPLY == 0)) && argv+=(-d)
        rand_below 4; ((REPLY == 0)) && argv+=(-i)
    fi
    case $((round % 5)) in
        0) argv+=(--parallel=1 --batch-size=2 -S2K -T/tmp) ;;
        1) argv+=(-k1,1 -k2,2) ;;
        2) argv+=(--key=1,1f) ;;
        3) argv+=(-b) ;;
        4) argv+=(--stable) ;;
    esac
    argv+=("$input")
    run_case "${argv[@]}"
done
printf 'sort complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
