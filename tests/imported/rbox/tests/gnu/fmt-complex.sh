#!/usr/bin/env bash
# GNU Coreutils 9.11 fmt option, paragraph, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "fmt-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/fmt
iterations=$(printenv RBOX_GNU_FMT_FUZZ_ITERATIONS 2>/dev/null || printf 200)
seed=$(printenv RBOX_GNU_FUZZ_SEED 2>/dev/null || printf 20260823)
[[ -x $runner && -x $rbox && -x $gnu && -c /dev/full \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-fmt.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/dir"
printf 'one two three four five six seven eight nine ten eleven twelve.\nsecond sentence follows here with words.\n\nshort paragraph.\n' >"$fixture/input"
printf 'alpha beta gamma delta epsilon zeta eta theta iota kappa\n' >"$fixture/a"
printf 'first line words here\n  second line indented words here\n  continuation indented words\n' >"$fixture/crown"
printf 'tag words on first line\n   body words continue here\n   another body line\n' >"$fixture/tagged"
printf '> quoted words on one line\n> continue on another line\nplain line stays untouched\n' >"$fixture/prefix"
printf 'word  word.   next\tword end\n' >"$fixture/spaces"
printf '\talpha beta gamma delta epsilon zeta eta\n\tmore words continue here\n' >"$fixture/tabs"
printf 'one two three four five six seven eight nine ten' >"$fixture/no-newline"
printf 'nested file\n' >"$fixture/dir/file"
: >"$fixture/empty"
for word_count in 998 999 10000; do
    for ((word=0; word<word_count; word++)); do
        ((word == 0)) || printf ' '
        printf y
    done >"$fixture/words-$word_count"
    printf '\n' >>"$fixture/words-$word_count"
done
for ((word=0; word<4099; word++)); do
    ((word == 0)) || {
        if ((word % 29 == 0)); then printf '\t'
        elif ((word % 17 == 0)); then printf '  '
        else printf ' '
        fi
    }
    if ((word % 23 == 0)); then printf 'word.'
    elif ((word % 11 == 0)); then printf '(xx)'
    else printf y
    fi
done >"$fixture/words-mixed"
printf '\n' >>"$fixture/words-mixed"
for length in 5000 5001; do
    for ((byte=0; byte<length; byte++)); do printf x; done >"$fixture/word-$length"
    printf '\n' >>"$fixture/word-$length"
done
printf '   > ' >"$fixture/prefix-long"
for ((byte=0; byte<5001; byte++)); do printf x; done >>"$fixture/prefix-long"
printf '\n' >>"$fixture/prefix-long"
printf '   \n\t\n \t \n' >"$fixture/blank-space"
printf '   ' >"$fixture/eof-space"
printf '>' >"$fixture/eof-prefix"
printf 'a\vb\na\fb\na\rb\n' >"$fixture/control-space"

pass=0 fail=0 case_number=0
run_input()
{
    local input=$1
    shift
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=fmt RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/$input" RBOX_GNU_SAME_CWD=1 \
        "$runner" fmt "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL fmt case=%d input=%q argv=' "$case_number" "$input"
        printf ' %q' "$@"; printf '\n'; sed -n '1,280p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_case() { run_input input "$@"; }
run_full()
{
    local label=$1 input=$2 gs=0 rs=0
    shift 2
    case_number=$((case_number + 1))
    "$gnu" "$@" <"$fixture/$input" >/dev/full 2>"$root/g.err" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=fmt "$rbox" fmt "$@" \
        <"$fixture/$input" >/dev/full 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL fmt /dev/full=%s case=%d status=%d/%d argv=' \
            "$label" "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}
run_bounded()
{
    local label=$1 input=$2 gs=0 rs=0
    case_number=$((case_number + 1))
    (ulimit -v 32768; /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$gnu" -w20 "$input" >/dev/null) 2>"$root/g.err" || gs=$?
    (ulimit -v 32768; _RBOX_TEST_NATIVE_COREUTILS=fmt \
        /opt/gnu/coreutils-9.11/bin/timeout 30s \
        "$rbox" fmt -w20 "$input" >/dev/null) 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL fmt bounded=%s case=%d status=%d/%d\n' \
            "$label" "$case_number" "$gs" "$rs"
        diff -u "$root/g.err" "$root/r.err" || true
        fail=$((fail + 1))
    fi
}

# Complete short/long option table, abbreviations, clusters, and errors.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case --crown-margin
run_case --crown
run_case --prefix='>'
run_case --pref '>'
run_case --split-only
run_case --spl
run_case --tagged-paragraph
run_case --tag
run_case --uniform-spacing
run_case --uni
run_case --width=20
run_case --wid 20
run_case --goal=15 --width=20
run_case --goa 15 -w20
run_case --unknown
run_case --help=x
run_case --version=x
run_case --crown-margin=x
run_case --prefix
run_case --width
run_case --goal
run_case -q
run_case -w
run_case -p
run_case -g
run_case -cstu -w20
run_case -csuw20
run_case -p'>' -w20
run_case -g15 -w20

# Obsolete width spelling, numeric validation, option ordering, and --.
run_case -20
run_case -0
run_case -2500
run_case -2501
run_case -72x
run_case -c -72
run_case -w0
run_case -w1
run_case -w2500
run_case -w2501
run_case -w32768
run_case -w-1
run_case -w1x
run_case -g0
run_case -g75
run_case -g76
run_case -w20 -g20
run_case -w20 -g21
run_case -- -20
run_case a --width=10
run_case --width=10 a

# Width/goal optimization and punctuation cost behavior.
run_case -w7
run_case -w8
run_case -w10
run_case -w20
run_case -w40
run_case -g15 -w20
run_case -w20 -g15
run_case -g60 -w72
run_input no-newline -w10
run_input empty -w10
run_input spaces -w12
run_input spaces -u -w12
run_input spaces --uniform-spacing --width=30

# Exact GNU MAXWORDS/MAXCHARS flushing, partial words, and copy_rest states.
run_input words-998 -w20
run_input words-999 -w20
run_input words-999 -c -w20
run_input words-999 -t -w20
run_input words-10000 -w20
run_input words-mixed -w75
run_input words-mixed -s -u -w20
run_input word-5000 -w20
run_input word-5001 -w20
run_input prefix-long -p '> ' -w20
run_input blank-space
run_input eof-space
run_input eof-prefix -p '>'
run_input control-space -s -w1
run_full data input
run_full help empty --help
run_full version empty --version

# The production formatter must retain GNU's bounded streaming behavior.
/opt/gnu/coreutils-9.11/bin/head -c 67108864 /dev/zero \
    | /opt/gnu/coreutils-9.11/bin/tr '\0' x >"$root/large-word"
set +o pipefail
/opt/gnu/coreutils-9.11/bin/yes y \
    | /opt/gnu/coreutils-9.11/bin/head -n 2000000 \
    | /opt/gnu/coreutils-9.11/bin/tr '\n' ' ' >"$root/many-words"
set -o pipefail
run_bounded large-word "$root/large-word"
run_bounded many-words "$root/many-words"

# Paragraph modes, prefix filtering, indentation, tabs, and combinations.
run_input crown -c -w25
run_input crown --crown-margin --width=25
run_input crown -s -w25
run_input crown -t -w25
run_input tagged -t -w25
run_input tagged -c -w25
run_input tagged -s -w25
run_input prefix -p '>' -w20
run_input prefix --prefix='>' --width=20
run_input prefix -p '> ' -w20
run_input prefix -p ' > ' -w20
run_input prefix -p '' -w20
run_input tabs -w24
run_input tabs -s -w24
run_input tabs -u -w24
run_input tabs -c -t -s -u -w24

# Files, repeated stdin, missing paths, directories, and operand ordering.
run_case a
run_case a crown
run_case crown a
run_case -
run_case - -
run_case a - crown
run_case missing
run_case a missing crown
run_case dir
run_case empty
run_case -- --help

# Stable randomized option/operand grammar.
state=$seed
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 18
    case $REPLY in
        0) run_case -c -w20 ;;
        1) run_case -s -u -w12 ;;
        2) run_case -t -g15 -w25 ;;
        3) run_case -p '>' -w20 prefix ;;
        4) run_case --crown --uniform --width=30 crown ;;
        5) run_case --split --goal=10 --width=15 spaces ;;
        6) run_case -20 -u a ;;
        7) run_case -c -72 ;;
        8) run_case --width=2501 ;;
        9) run_case --goal=76 ;;
        10) run_case a missing crown ;;
        11) run_case -- a --width=10 ;;
        12) run_case -cstu -w30 tagged ;;
        13) run_case -p'' -w1 no-newline ;;
        14) run_case --help ;;
        15) run_case --version ;;
        16) run_case --unknown -w20 ;;
        *) run_case -g0 -w0 ;;
    esac
done

echo "GNU fmt complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
