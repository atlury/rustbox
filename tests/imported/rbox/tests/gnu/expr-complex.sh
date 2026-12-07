#!/usr/bin/env bash
# GNU Coreutils 9.11 expr parser, arithmetic, BRE, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "expr-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
oracle=${RBOX_GNU_EXPR_ORACLE:-/opt/gnu/coreutils-9.11/bin/expr}
iterations=$(printenv RBOX_GNU_EXPR_FUZZ_ITERATIONS 2>/dev/null || printf 200)
seed=$(printenv RBOX_GNU_FUZZ_SEED 2>/dev/null || printf 20260823)
[[ -x $runner && -x $rbox && -x $oracle && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-expr.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
locale_oracle=$oracle
locale_path=/usr/lib/locale
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    printf '#!/bin/bash\nexec %q --library-path %q %q "$@"\n' \
        "$host_loader" "$host_library_path" "$oracle" >"$root/locale-oracle"
    chmod +x "$root/locale-oracle"
    locale_oracle=$root/locale-oracle
    locale_path=$RBOX_GNU_HOST_ROOT/usr/lib/locale
fi
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=expr "$runner" expr "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL expr case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_full()
{
    case_number=$((case_number + 1))
    local gs=0 rs=0
    "$oracle" "$@" >/dev/full 2>"$root/g.err" || gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=expr "$rbox" expr "$@" \
        >/dev/full 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL expr /dev/full case=%d status=%d/%d argv=' \
            "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.err" "$root/r.err" || :
        fail=$((fail + 1))
    fi
}
run_utf8()
{
    case_number=$((case_number + 1))
    local gs=0 rs=0
    env -i LC_ALL=C.UTF-8 LOCPATH="$locale_path" TZ=UTC0 PATH=/usr/bin:/bin \
        "$locale_oracle" "$@" >"$root/g.out" 2>"$root/g.err" || gs=$?
    env -i LC_ALL=C.UTF-8 TZ=UTC0 PATH=/usr/bin:/bin \
        _RBOX_TEST_NATIVE_COREUTILS=expr "$rbox" expr "$@" \
        >"$root/r.out" 2>"$root/r.err" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        printf 'FAIL expr UTF-8 case=%d status=%d/%d argv=' \
            "$case_number" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
        fail=$((fail + 1))
    fi
}

# Sole standard options, -- handling, and operand-like options.
run_case --help
run_case --he
run_case --version
run_case --ver
run_case --unknown
run_case --help=x
run_case -- --help
run_case -- -11 + 12
run_case 1 --help
run_case -0
run_full --help
run_full --version
run_full 1 + 2

# Exact grammar and diagnostics at every precedence level.
run_case
run_case --
run_case 9 9
run_case 2 +
run_case 2 :
run_case length
run_case match a
run_case substr abc 1
run_case index abc
run_case '(' 2
run_case '(' 2 a
run_case ')'
run_case 3 + -
run_case x '*' 2
run_case 1 / 0
run_case 1 % 0

# Arbitrary precision, signs, truncating division, and remainder sign.
run_case 5 + 6
run_case 5 - 6
run_case -2 + -2
run_case -100 / 6
run_case 100 / -6
run_case -100 / -6
run_case -100 % 6
run_case 100 % -6
run_case 98782897298723498732987928734 + 1
run_case 98782897298723498732987928734 + 98782897298723498732987928735
run_case 98782897298723498732987928734 '*' 98782897298723498732987928735
run_case 9758060798730154302876482828124348356960410232492450771490 / 98782897298723498732987928734
run_case 0000000000000000005 + 0007

# Short circuiting, null rules, precedence, parentheses, and comparisons.
run_case 1 '|' 1 / 0
run_case 0 '&' 1 / 0
run_case 1 '|' '(' 0 '&' '(' 1 / 0 ')' ')'
run_case 0 '&' '(' 1 '|' '(' 1 / 0 ')' ')'
run_case '' '|' ''
run_case 00
run_case -0
run_case -
run_case 00 '<' 0!
run_case -2417851639229258349412352 '<' 2417851639229258349412352
run_case 9 + '(' 100 % 6 ')'
run_case 9 / '(' '(' 100 % 6 ')' - 8 ')'
run_case 5 = 05
run_case 5 == 05
run_case apple '<' banana
run_case banana '>=' apple
run_case 1 + 2 '*' 3

# Recursive keywords, literal quoting, logical characters, and GNU BRE.
run_case + length
run_case + /
run_case length abcdef
run_case length ''
run_case substr abcdef 2 3
run_case substr abcdef 0 3
run_case substr abcdef 2 x
run_case substr abcdef 999999999999999999999999 1
run_case index abcdef fb
run_case index abcdef ''
run_case match abcdef ab
run_case abcdef : ab
run_case abc : 'a\(b\)c'
run_case a : '\(b\)*'
run_case abc : '\(\)'
run_case abbccd : 'a\(\([bc]\)\2\)*d'
run_case abbbd : 'a\(\(b\)*\2\)*d'
run_case '{1}a' : '\(\{1\}a\)'
run_case a : 'a\{,2\}'
run_case _ : 'a\('
run_case _ : 'a\{32768\}'

# Configured multibyte logical-character traversal and collation state.
run_utf8 length 'αβ😀'
run_utf8 substr 'aα😀z' 2 2
run_utf8 substr 'aα😀z' 3 9
run_utf8 index 'aα😀z' '😀α'
run_utf8 match 'αβ' '\(α\)'
run_utf8 'αβ' : 'α.'
run_utf8 length $'\xffä'
run_utf8 index $'a\xffä' $'\xff'

# Deterministic randomized argv grammar.  The oracle decides validity.
state=$seed
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
random_integer()
{
    rand_below 2000001
    value=$((REPLY - 1000000))
    rand_below 5
    case $REPLY in
        0) RANDOM_VALUE="000$value" ;;
        1) RANDOM_VALUE=$value ;;
        2) RANDOM_VALUE="$value""987828972987234987329" ;;
        3) RANDOM_VALUE=-0 ;;
        *) RANDOM_VALUE=0 ;;
    esac
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    random_integer; left=$RANDOM_VALUE
    random_integer; right=$RANDOM_VALUE
    rand_below 14
    case $REPLY in
        0) run_case "$left" + "$right" ;;
        1) run_case "$left" - "$right" ;;
        2) run_case "$left" '*' "$right" ;;
        3) run_case "$left" / "$right" ;;
        4) run_case "$left" % "$right" ;;
        5) run_case "$left" '<' "$right" ;;
        6) run_case "$left" = "$right" ;;
        7) run_case "$left" '|' "$right" / 0 ;;
        8) run_case "$left" '&' "$right" / 0 ;;
        9) run_case -- "$left" + "$right" ;;
        10) run_case substr abcdef "$left" "$right" ;;
        11) run_case index "ab$left""cd" "$right" ;;
        12) run_case match "ab$left" 'a\(b*\)' ;;
        *) rand_below 2; if ((REPLY)); then run_case --help; else run_case --version; fi ;;
    esac
done

echo "GNU expr complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
