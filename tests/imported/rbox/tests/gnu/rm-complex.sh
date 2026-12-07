#!/usr/bin/env bash
# GNU Coreutils 9.11 rm parser, traversal, prompt, and effect differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_RM_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-rm.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/tree/sub/deep" "$fixture/empty" "$fixture/nonempty" \
    "$fixture/space dir" "$fixture/dot-parent/child"
printf 'payload\nsecond line\n' >"$fixture/data"
printf 'nested\n' >"$fixture/tree/a"
printf 'leaf\n' >"$fixture/tree/sub/b"
printf 'deep\n' >"$fixture/tree/sub/deep/c"
printf 'kept\n' >"$fixture/nonempty/file"
touch "$fixture/f1" "$fixture/f2" "$fixture/f3" "$fixture/f4" "$fixture/f5"
touch "$fixture/-dash" "$fixture/--help" "$fixture/space name" "$fixture/line
name" "$fixture/quote'file" "$fixture/back\\slash"
ln -s tree "$fixture/link-dir"
ln -s nowhere "$fixture/dangling"
ln "$fixture/data" "$fixture/hardlink"
mkfifo "$fixture/fifo"
printf 'y\n' >"$root/yes"
printf 'n\n' >"$root/no"
printf 'yes\nno\ny\nn\ny\ny\ny\ny\ny\ny\n' >"$root/mixed"
: >"$root/eof"

pass=0 fail=0 case_number=0
run_case()
{
    local input=$1 posix=$2
    shift 2
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_ALLOW_HOST_MUTATING=1
        RBOX_GNU_FIXTURE="$fixture"
        RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_STDIN="$root/$input")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" rm "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL rm case=%d input=%s posix=%s argv=' "$case_number" "$input" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete parser surface, abbreviations, required/optional values, and errors.
run_case eof 0
run_case eof 0 -f
run_case eof 0 --force
run_case eof 0 --help
run_case eof 0 --version
run_case eof 0 --help=x
run_case eof 0 --version=x
run_case eof 0 --unknown
run_case eof 0 -x
run_case eof 0 -rZ
run_case eof 0 --force=x missing
run_case eof 0 --recursive=x missing
run_case eof 0 --dir=x missing
run_case eof 0 --one-file-system=x missing
run_case eof 0 --no-preserve-root=x missing
run_case eof 0 --no-pres missing
run_case eof 0 --preserve-root=x missing
run_case eof 0 --preserve-root=all missing
run_case eof 0 --interactive=x missing
run_case eof 0 --interactive= missing
run_case eof 0 --interactive=n missing
run_case eof 0 --interactive=nev missing
run_case eof 0 --interactive=no missing
run_case eof 0 --interactive=non missing
run_case eof 0 --interactive=o missing
run_case eof 0 --interactive=a missing
run_case eof 0 --interactive=y missing
run_case eof 0 --inter=always missing
run_case eof 0 ---presume-input-tty missing
run_case eof 0 --
run_case eof 0 ''
run_case eof 0 -

# File types, quoting, dash hints, option precedence, permutation, and POSIX stop.
run_case eof 0 f1
run_case eof 0 -v data
run_case eof 0 dangling
run_case eof 0 link-dir
run_case eof 0 link-dir/
run_case eof 0 fifo
run_case eof 0 "space name"
run_case eof 0 $'line\nname'
run_case eof 0 "quote'file"
run_case eof 0 'back\slash'
run_case eof 0 -- -dash
run_case eof 0 ./-dash
run_case eof 0 -dash
run_case eof 0 missing f1
run_case eof 0 -f missing f1
run_case eof 0 missing -f
run_case eof 1 missing -f
run_case eof 0 -if f1
run_case no 0 -fi f1
run_case no 0 f1 -i
run_case no 1 f1 -i

# Directory modes, physical traversal, root guards, and postorder effects.
run_case eof 0 empty
run_case eof 0 -d empty
run_case eof 0 -dv empty
run_case eof 0 -d nonempty
run_case eof 0 -r tree
run_case eof 0 -Rv tree
run_case eof 0 -rv tree///
run_case eof 0 -dv empty///
run_case eof 0 -rv link-dir///
run_case eof 0 --recursive --one-file-system tree
run_case eof 0 --preserve-root=all -r tree
run_case eof 0 --no-preserve-root -r tree
run_case eof 0 -r .
run_case eof 0 -r ..
run_case eof 0 -r tree/.
run_case eof 0 -r tree/..
run_case eof 0 -r /
run_case eof 0 -r //

# Per-entry and prompt-once decisions, including declined-child propagation.
run_case no 0 -i f1
run_case yes 0 -i f1
run_case no 0 -di empty
run_case yes 0 -di empty
run_case no 0 -ri tree
run_case mixed 0 -ri tree
run_case mixed 0 -riv tree
run_case yes 0 -I f1 f2 f3
run_case no 0 -I f1 f2 f3 f4
run_case yes 0 -I f1 f2 f3 f4
run_case no 0 -Ir tree
run_case yes 0 -Irv tree
run_case yes 0 --interactive=never f1
run_case no 0 --interactive=once f1 f2 f3 f4
run_case yes 0 --interactive=always f1

# Operand-aware randomized flags, conflicts, stops, prompts, and effects.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-d -f -i -I -r -R -v -rf -ri -rI -fv -if -fi -Rdv
    --force --interactive --interactive=never --interactive=once
    --interactive=always --interactive=n --interactive=o --interactive=a
    --one-file-system --no-preserve-root --preserve-root
    --preserve-root=all --recursive --dir --verbose ---presume-input-tty
    --fo --inter --one --pres --rec --ver --help --version --unknown -x --)
operands=(f1 f2 f3 f4 f5 data empty nonempty tree dangling link-dir fifo
    missing -dash --help 'space name' $'line\nname' "quote'file" 'back\slash' '')
inputs=(eof yes no mixed)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    rand_below 6; operand_count=$REPLY
    for ((i=0; i<option_count; i++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    for ((i=0; i<operand_count; i++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    rand_below 2
    if ((REPLY == 1 && ${#argv[@]} > 1)); then
        for ((i=${#argv[@]}-1; i>0; i--)); do
            rand_below $((i + 1)); j=$REPLY
            tmp=${argv[$i]}; argv[$i]=${argv[$j]}; argv[$j]=$tmp
        done
    fi
    rand_below "${#inputs[@]}"; input=${inputs[$REPLY]}
    rand_below 5; posix=$((REPLY == 0 ? 1 : 0))
    run_case "$input" "$posix" "${argv[@]}"
done

echo "GNU rm complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
