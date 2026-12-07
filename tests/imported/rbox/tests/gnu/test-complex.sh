#!/usr/bin/env bash
# GNU Coreutils 9.11 test/[ expression, diagnostic, file-primary, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_test=${RBOX_GNU_TEST:-/opt/gnu/coreutils-9.11/bin/test}
gnu_bracket=${RBOX_GNU_BRACKET:-/opt/gnu/coreutils-9.11/bin/[}
iterations=${RBOX_GNU_TEST_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu_test && -x $gnu_bracket \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
export RBOX_GNU_ALLOW_HOST=${RBOX_GNU_ALLOW_HOST:-1}
root=$(mktemp -d /tmp/rbox-gnu-test.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir"
printf payload >"$fixture/file"
: >"$fixture/empty"
printf nested >"$fixture/dir/child"
ln "$fixture/file" "$fixture/hard"
ln -s file "$fixture/link"
ln -s missing "$fixture/dangling"
mkfifo "$fixture/fifo"
chmod 6755 "$fixture/file"
chmod 1755 "$fixture/dir"
touch -a -t 202001010000 "$fixture/file"
touch -m -t 202101010000 "$fixture/file"
touch -a -t 202201010000 "$fixture/empty"
touch -m -t 202101010000 "$fixture/empty"
pass=0 fail=0 case_number=0
run_case()
{
    local command=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE="$command" RBOX_GNU_FIXTURE="$fixture" \
        "$runner" "$command" "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL %q case=%d argv=' "$command" "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,360p' "$root/result"
        fail=$((fail + 1))
    fi
}
t() { run_case test "$@"; }
b() { run_case '[' "$@"; }
run_bracket_write_failure()
{
    local option=$1
    local gnu=/opt/gnu/coreutils-9.11/bin/'['
    local rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
    local gnu_status=0 rbox_status=0
    case_number=$((case_number + 1))
    env -i LC_ALL=C TZ=UTC0 "$gnu" "$option" >/dev/full 2>"$root/gnu.full.err" \
        || gnu_status=$?
    env -i LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS='[' "$rbox" '[' "$option" \
        >/dev/full 2>"$root/rbox.full.err" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$root/gnu.full.err" "$root/rbox.full.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL [ write case=%d option=%q status GNU=%d Rbox=%d\n' \
            "$case_number" "$option" "$gnu_status" "$rbox_status"
        diff -u "$root/gnu.full.err" "$root/rbox.full.err" | sed -n '1,120p' || true
        fail=$((fail + 1))
    fi
}

# Empty and single-token forms.  `test` deliberately treats help/version as strings.
t
t ''
t x
t -
t --
t -n
t -z
t --help
t --version
b ']'
b '' ']'
b x ']'
b --help
b --version
b --help ']'
b --version ']'
b x
b x ']' extra
run_bracket_write_failure --help
run_bracket_write_failure --version

# Every string, integer, length, boolean, parenthesis, and precedence form.
t -n x
t -n ''
t -z ''
t -z x
t x = x
t x == x
t x != y
t a '<' b
t b '>' a
t -l abc -eq 3
t 3 -eq -l abc
t -l abc = abc
t abc = -l abc
for op in -eq -ne -lt -le -gt -ge; do
    t 00000000000000000000042 "$op" +42
    t -999999999999999999999 "$op" 2
    t '  -001  ' "$op" -1
done
t 0x10 -eq 16
t + -eq 0
t --1 -eq -1
t ! x
t ! ''
t ! ! x
t '(' x ')'
t '(' '' ')'
t '(' '!' '=' '!' ')'
t '(' '(' '=' '(' ')'
t x -a y
t '' -a y
t '' -o y
t x -o '' -a ''
t '!' '(' x -a '' ')'
t '(' x -o '' ')' -a y
t x -a y -o '' -a z
t x -o y extra
t ')' -a -o
t '(' x
t x ')'
t -q x
t x xx y
t x -eq
t x y
t $'\xff' xx y
t $'\xff' -eq 1
t $'line\nname' xx z
t "'" -eq 1

# Complete file-primary surface and timestamp/inode edge behavior.
for op in -e -f -d -b -c -p -S -s -u -g -k -O -G -r -w -x -h -L -N; do
    t "$op" file
    t "$op" missing
done
t -d dir
t -k dir
t -p fifo
t -c /dev/null
t -h link
t -L dangling
t -e dangling
t -N file
t -N empty
t file -ef hard
t file -ef link
t file -ef empty
t file -nt empty
t empty -ot file
t file -nt missing
t missing -ot file
t missing -nt file
t file -ot missing
t -l abc -nt file
t file -ot -l abc
t -l abc -ef file
t -t 0
t -t -1
t -t 2147483648
t -t 999999999999999999999999999999
t -t invalid

# The bracket spelling shares all expression behavior while requiring its terminator.
b -n x ']'
b x = x ']'
b -l abc -eq 3 ']'
b '!' '(' x -a '' ')' ']'
b -e file ']'
b file -ef hard ']'
b -t invalid ']'
b '(' x ']'

# Stable random token grammar stresses every operator in arbitrary positions.
tokens=('' x y 0 1 -1 +1 0002 999999999999999999999 invalid
    '!' '(' ')' -a -o -n -z -e -f -d -b -c -p -S -s -u -g -k
    -O -G -r -w -x -h -L -N -t -l = == '!=' '<' '>'
    -eq -ne -lt -le -gt -ge -nt -ot -ef -- --help --version -q
    file empty dir fifo link dangling hard missing /dev/null)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 12
    count=$REPLY
    for ((i=0; i<count; i++)); do
        rand_below "${#tokens[@]}"
        argv+=("${tokens[$REPLY]}")
    done
    t "${argv[@]}"
    bracket_argv=("${argv[@]}")
    rand_below 5
    if ((REPLY != 0)); then bracket_argv+=(']'); fi
    b "${bracket_argv[@]}"
done
echo "GNU test/[ complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations-per-command"
((fail == 0))
