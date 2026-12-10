#!/usr/bin/env bash
# GNU Coreutils 9.11 tsort parser, graph, cycle, byte, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -c /dev/full ]] || {
    echo "tsort-complex: /dev/full must be a character device" >&2
    exit 2
}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/tsort
iterations=${RBOX_GNU_TSORT_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-tsort.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture"
mkdir "$root/fixture/dir"
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1))
    local status=0
    if [[ ${case_posix:-0} == 1 ]]; then
        RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=tsort RBOX_GNU_POSIXLY_CORRECT=1 \
            RBOX_GNU_STDIN="${case_input:-/dev/null}" \
            RBOX_GNU_FIXTURE="${case_fixture:-}" \
            "$runner" tsort "$@" >"$root/result" 2>&1 || status=$?
    else
        RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=tsort RBOX_GNU_STDIN="${case_input:-/dev/null}" \
            RBOX_GNU_FIXTURE="${case_fixture:-}" \
            "$runner" tsort "$@" >"$root/result" 2>&1 || status=$?
    fi
    if ((status == 0)); then
        pass=$((pass + 1))
    else
        printf 'FAIL tsort case=%d argv=' "$case_number"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,420p' "$root/result"
        fail=$((fail + 1))
    fi
    unset case_input case_fixture case_posix
}

input_case()
{
    local label=$1 data=$2
    shift 2
    printf '%b' "$data" >"$root/input-$case_number-$label"
    case_input="$root/input-$case_number-$label"
    run_case "$@"
}

# Complete option grammar, aliases, abbreviations, clustering, permutation,
# POSIX stopping, operands, and diagnostics.
run_case --help
run_case --hel
run_case --he
run_case --h
run_case --version
run_case --vers
run_case --ver
run_case --v
run_case --help=x
run_case --version=x
run_case --unknown
run_case ---help
run_case -x
run_case -wx
run_case -w
run_case -ww
run_case -www
run_case -w -w -w
run_case --
run_case -
run_case one two
run_case -- one two
run_case -w one -w
case_posix=1 run_case one -w
case_posix=1 run_case -w one
case_posix=1 run_case -- one
run_case missing

printf 'a b\nb c\n' >"$root/fixture/graph"
printf 'a b\nb c\n' >"$root/fixture/space graph"
printf 'a b\nb c\n' >"$root/fixture/-w"
case_fixture="$root/fixture" run_case graph
case_fixture="$root/fixture" run_case -w graph
case_fixture="$root/fixture" run_case graph -w
case_fixture="$root/fixture" case_posix=1 run_case graph -w
case_fixture="$root/fixture" run_case 'space graph'
case_fixture="$root/fixture" run_case -- -w
case_fixture="$root/fixture" run_case -- graph
case_fixture="$root/fixture" run_case dir

# Exact tokenization, ordering, duplicate-relation, queue, and cycle behavior.
input_case empty ''
input_case one-self 'one one\n'
input_case many-self 'z z\na a\nm m\n'
input_case chain 'a b\nb c\nc d\nd e\n'
input_case reverse-chain 'd e\nc d\nb c\na b\n'
input_case independent 'z z\na a\ny y\nb b\n'
input_case branch 'a c\nb c\nc d\n'
input_case queue-order 'a d\na c\nb e\nb d\nc f\nd f\ne f\n'
input_case duplicate 'a b\na b\na b\nb c\nb c\n'
input_case duplicate-reversed 'b c\na b\nb c\na b\n'
input_case mixed-space $'  a\tb\n b   c\t\tc d\n'
input_case no-final-newline 'a b\nb c'
input_case cr-is-data $'a\rb c\rd\n'
input_case vt-is-data $'a\vb c\vd\n'
input_case ff-is-data $'a\fb c\fd\n'
input_case high-bytes $'a\200 b\nb c\377\n'
# GNU readtoken counts bytes through a NUL, while its C-string node table
# truncates each token at the first NUL (including to an empty node name).
printf 'a\0x b\n' >"$root/nul-left"; case_input="$root/nul-left" run_case
printf 'a b\0x\n' >"$root/nul-right"; case_input="$root/nul-right" run_case
printf '\0x y\n' >"$root/nul-leading"; case_input="$root/nul-leading" run_case
printf '\0 y\n' >"$root/nul-only"; case_input="$root/nul-only" run_case
printf 'a\0x b\na\0z c\n' >"$root/nul-alias"; case_input="$root/nul-alias" run_case
input_case odd-one 'a\n'
input_case odd-three 'a b c\n'
input_case cycle-two 'a b\nb a\n'
input_case cycle-three 'a b\nb c\nc a\n'
input_case cycle-with-tail 'a b\nb c\nc b\nc d\n'
input_case cycle-with-head 'a b\nb c\nc a\nx a\n'
input_case duplicate-cycle 'a b\na b\nb a\nb a\n'
input_case two-cycles 'a b\nb a\nc d\nd c\n'
input_case joined-cycles 'a b\nb a\nb c\nc d\nd c\n'
input_case self-plus-cycle 'a a\na b\nb a\nc c\n'
input_case cycle-permuted 'c a\nb c\na b\ne d\nd e\n'
input_case w-cycle 'a b\nb c\nc a\n' -www
input_case dash-operand 'a b\nb c\n' -- -

# Long labels and a long chain exercise allocation and output boundaries.
long_a=$(printf '%04096d' 0 | tr 0 a)
long_b=$(printf '%04096d' 0 | tr 0 b)
printf '%s %s\n' "$long_a" "$long_b" >"$root/long-labels"
case_input="$root/long-labels" run_case
for ((index=0; index<1000; index++)); do
    printf 'node%04d node%04d\n' "$index" "$((index + 1))"
done >"$root/long-chain"
case_input="$root/long-chain" run_case -w

# GNU's close_stdout path must be preserved when output storage rejects data.
case_number=$((case_number + 1))
printf 'a b\nb c\n' >"$root/write-input"
gnu_status=0 rbox_status=0
"$gnu" <"$root/write-input" >/dev/full 2>"$root/gnu-write.err" || gnu_status=$?
_RBOX_TEST_NATIVE_COREUTILS=tsort "$rbox" tsort <"$root/write-input" \
    >/dev/full 2>"$root/rbox-write.err" || rbox_status=$?
if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu-write.err" "$root/rbox-write.err"; then
    pass=$((pass + 1))
else
    echo "FAIL tsort write-error statuses=$gnu_status/$rbox_status"
    diff -u "$root/gnu-write.err" "$root/rbox-write.err" || true
    fail=$((fail + 1))
fi

for option in --help --version; do
    case_number=$((case_number + 1))
    gnu_status=0 rbox_status=0
    "$gnu" "$option" >/dev/full 2>"$root/gnu-option-write.err" || gnu_status=$?
    _RBOX_TEST_NATIVE_COREUTILS=tsort "$rbox" tsort "$option" \
        >/dev/full 2>"$root/rbox-option-write.err" || rbox_status=$?
    if [[ $gnu_status == "$rbox_status" ]] &&
       cmp -s "$root/gnu-option-write.err" "$root/rbox-option-write.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tsort $option write-error statuses=$gnu_status/$rbox_status"
        diff -u "$root/gnu-option-write.err" "$root/rbox-option-write.err" || true
    fi
done

# Seeded graph and option fuzzing.  Relations retain duplicates and cycles,
# separators vary over the three delimiters GNU tsort recognizes, and every
# option form participates in random multi-flag command lines.
options=(-w -ww -www -- --help --hel --version --ver --help=x --version=x
    --unknown ---help -x -wx - -w)
state=$((seed & 2147483647))
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    : >"$root/fuzz-input"
    rand_below 17; node_count=$((REPLY + 1))
    rand_below 49; relation_count=$REPLY
    for ((relation=0; relation<relation_count; relation++)); do
        rand_below "$node_count"; left=$REPLY
        rand_below "$node_count"; right=$REPLY
        rand_below 8
        case $REPLY in
            0) separator=' ' ;;
            1) separator=$'\t' ;;
            *) separator=$'\n' ;;
        esac
        rand_below 10
        if ((REPLY == 0)); then
            printf 'n%02d\0tail%s' "$left" "$separator" >>"$root/fuzz-input"
        else
            printf 'n%02d%s' "$left" "$separator" >>"$root/fuzz-input"
        fi
        rand_below 3
        case $REPLY in
            0) separator=' ' ;;
            1) separator=$'\t' ;;
            *) separator=$'\n' ;;
        esac
        rand_below 10
        if ((REPLY == 0)); then
            printf 'n%02d\0tail%s' "$right" "$separator" >>"$root/fuzz-input"
        else
            printf 'n%02d%s' "$right" "$separator" >>"$root/fuzz-input"
        fi
    done
    argv=()
    rand_below 6; option_count=$REPLY
    for ((index=0; index<option_count; index++)); do
        rand_below "${#options[@]}"
        argv+=("${options[$REPLY]}")
    done
    # Keep most iterations on graph behavior while still fuzzing operand and
    # POSIX option-stopping interactions in a deterministic minority.
    rand_below 5
    case $REPLY in
        0) argv+=(-) ;;
        1) argv+=(missing) ;;
    esac
    rand_below 5
    ((REPLY == 0)) && case_posix=1
    case_input="$root/fuzz-input" run_case "${argv[@]}"
done

echo "GNU tsort complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
