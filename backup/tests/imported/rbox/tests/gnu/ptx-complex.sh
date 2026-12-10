#!/bin/bash
# GNU Coreutils 9.11 ptx option grammar, context layout, parameter tables,
# traditional output effects, regex behavior, and seeded argv fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u
[[ -f /etc/apk/repositories ]] || { echo "ptx-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }

runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
seed=${RBOX_GNU_SEED:-20260824}
iterations=${RBOX_GNU_FUZZ_CASES:-192}
root=$(mktemp -d /tmp/rbox-gnu-ptx-complex.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture"
printf 'REF1 The quick brown fox.  Jumps over THE lazy dog!\nREF2 alpha_beta 123 gamma?\tDelta epsilon\n' >"$root/input"
printf 'first file words.  Shared alpha beta!\n' >"$fixture/f1"
printf 'second file WORDS?\tshared gamma delta\n' >"$fixture/f2"
printf 'R01 input references are omitted words\nR02 another referenced line\n' >"$root/references"
printf 'aba abab aaaa ababcdcd ababab abcabc cdcd ABab aBa alpha-alpha\n' >"$root/backrefs"
printf 'a\0A\0\n' >"$root/nul-backref"
printf ' _0123456789\t\n' >"$root/break"
printf 'the\nfox\nalpha\nwords\n' >"$root/ignore"
printf 'quick\nbrown\nDelta\nepsilon\nshared\n' >"$root/only"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_STDIN="$root/input" "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx case=%d seed=%s argv=' "$case_number" "$seed"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_reference()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_STDIN="$root/references" "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx references case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_nul_backref()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_STDIN="$root/nul-backref" "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx NUL backreference case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_backrefs()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_STDIN="$root/backrefs" "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx backreference case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_files()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_FIXTURE="$fixture" "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx files case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_tree()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_COMPARE_TREE=1 \
        "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx tree case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=ptx RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_STDIN="$root/input" \
        "$runner" ptx "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL ptx POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}

# Complete public grammar, long abbreviations, parser ordering, formats,
# references, sentence/word regexes, selection tables, and narrow layouts.
run_case --help
run_case --version
run_case
run_case -w10
run_case -w1
run_case -w2 -g1
run_case -w33 -t
run_case -t -w33
run_case -g1 -w20
run_case -g 010 -w40
run_case -F X -w20
run_case -F '\x2f' -w20
run_case -F '\0' -w20
run_case -F 'abc\cdef' -w20
run_case -F '' -w20
run_case -M zz -O
run_case --macro=zz --format=roff
run_case -T
run_case --format=t
run_case --form=r
run_case -O -T -O
run_case -A -w40
run_case -A -R -w40
run_case -r -w40
run_case -r -A -R -w40
run_reference -r -w40
run_reference -r -R -w40
run_reference -r -A -w40
run_case -S '[.!?][ ]*' -w30
run_case --sentence-regexp='' -w30
run_case -S '^'
run_case -W '[A-Za-z]+' -w30
run_backrefs -W '\(a\)b\1' -w30
run_backrefs -W '\(ab\)\1' -w30
run_backrefs -W '\(a+\)\1' -w30
run_backrefs -W '\(ab\|cd\)\1' -w30
run_backrefs -W '\(a*\)b\1' -w30
run_backrefs -W '\(\(a\)b\)\1\2' -w30
run_backrefs -W '\(abc\)\1' -w30
run_backrefs -W '\([[:alpha:]]+\)-\1' -w30
run_backrefs -W '\(ab\)\1*' -w30
run_backrefs -W '\(a?\)b\1' -w30
run_backrefs -W '\(a\{1,3\}\)\1' -w30
run_nul_backref -f -W '\(a[^x]\)\1' -w40
run_case -W '[z-a]' -w30
run_case -W '[[:foo:]]' -w30
run_case -W '^' -w30
run_case -b "$root/break" -w30
run_case -i "$root/ignore" -w30
run_case -f -i "$root/ignore" -w30
run_case -o "$root/only" -w30
run_case -i "$root/ignore" -o "$root/only" -w30
run_case -AFZ
run_case --auto-ref --right --width=40
run_case --trad -w40
run_case --typeset --width=41
run_files f1
run_files f1 f2
run_files -A -w40 f1 f2
run_files -f -i "$root/ignore" f1 f2
run_tree -G f1 output
run_tree -G -O -Mzz f1 roff-output
run_tree -G -T f2 tex-output
run_tree -G f1 /missing/output
run_posix --help
run_posix -w20
run_posix -w20 operand
run_posix operand -w20
run_posix operand --help

# Invalid and ambiguous option spellings, required values, numeric syntax,
# format values, regex compilation, and traditional operand arity.
run_case --unknown
run_case -x
run_case --help=x
run_case --version=x
run_case --f
run_case --r
run_case --format=
run_case --format=x
run_case --format
run_case -F
run_case -M
run_case -S
run_case -W
run_case -b
run_case -i
run_case -o
run_case -g
run_case -g0
run_case -g-1
run_case -g08
run_case -g9223372036854775808
run_case -w
run_case -w0
run_case -w-1
run_case -w08
run_case -w9223372036854775808
run_case -W '['
run_case -W '\('
run_case -W '\)'
run_case -W '\1'
run_case -W '[[.missing.]]'
run_files -G f1 output extra
run_case -- -x

# Seeded grammar-aware combinations. Patterns that GNU itself loops on during
# field planning (for example a zero-length -W alternative) are intentionally
# represented by the bounded original regression rather than an unbounded run.
state=$((seed & 2147483647))
next_random() { state=$(((state * 1103515245 + 12345) & 2147483647)); }
widths=(10 20 33 40 72 100)
gaps=(1 2 3 7 010 +2)
flags=(-A -G -O -R -T -f -r -t)
formats=(--format=roff --format=tex --form=r --form=t)
sentences=(-S '[.!?][ ]*' -S '' -S '\n')
words=(-W '[A-Za-z]+' -W '[A-Z]+' -W '\(a\)b\1' -W '[z-a]')
invalid=(--unknown --format=x -g0 -g08 -w0 -w08 -W '\(' -W '\1')
for ((iteration=0; iteration<iterations; iteration++)); do
    next_random; bits=$state; argv=()
    next_random; argv+=(-w "${widths[state % ${#widths[@]}]}")
    ((bits & 1)) && { next_random; argv+=(-g "${gaps[state % ${#gaps[@]}]}"); }
    ((bits & 2)) && { next_random; argv+=("${flags[state % ${#flags[@]}]}"); }
    ((bits & 4)) && { next_random; argv+=("${flags[state % ${#flags[@]}]}"); }
    ((bits & 8)) && { next_random; argv+=("${formats[state % ${#formats[@]}]}"); }
    ((bits & 16)) && { next_random; at=$((state % (${#sentences[@]} / 2))); argv+=("${sentences[at * 2]}" "${sentences[at * 2 + 1]}"); }
    ((bits & 32)) && { next_random; at=$((state % (${#words[@]} / 2))); argv+=("${words[at * 2]}" "${words[at * 2 + 1]}"); }
    ((bits & 64)) && argv+=(-F X)
    ((bits & 128)) && { next_random; case $((state % 3)) in 0) argv+=(-i "$root/ignore");; 1) argv+=(-o "$root/only");; 2) argv+=(-b "$root/break");; esac; }
    next_random
    if ((state % 9 == 0)); then
        next_random; at=$((state % (${#invalid[@]} / 2))); argv+=("${invalid[at * 2]}" "${invalid[at * 2 + 1]}")
    fi
    run_case "${argv[@]}"
done

echo "GNU ptx complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
