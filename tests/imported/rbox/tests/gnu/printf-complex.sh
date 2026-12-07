#!/usr/bin/env bash
# GNU Coreutils 9.11 printf option, format, argument, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "printf-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu_printf=/opt/gnu/coreutils-9.11/bin/printf
iterations=${RBOX_GNU_PRINTF_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
[[ -x $runner && -x $rbox && -x $gnu_printf && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-printf.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=printf "$runner" printf "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL printf case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=printf RBOX_GNU_POSIXLY_CORRECT=1 \
        "$runner" printf "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL printf POSIX case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,300p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete command-line option handling and exact option/literal distinctions.
run_case
run_case --help
run_case --version
run_case --
run_case -- '%s' value
run_case -- --help
run_case -- --version
run_case --help=x
run_case --version=x
run_case --hel
run_case --ver
run_case --unknown
run_case -x
run_case --help extra
run_case --version extra
run_case literal extra
run_case --help '%s' extra
run_posix --help
run_posix --version
run_posix -- --help

# Literal text, percent signs, format reuse, missing and excess arguments.
run_case ''
run_case plain
run_case 'line\nnext\tend\n'
run_case '%%'
run_case '%%%s%%' x
run_case '%s' alpha
run_case '%s:%s\n' alpha beta gamma delta
run_case '%s:%s\n' alpha
run_case '%s' ''
run_case '%s' alpha beta
run_case literal alpha beta
run_case '%c%c%c' abc '' z
run_case '%10s|%-10s|%.3s|%10.3s' abc abc abc abc
run_case '%*s|%.*s|%*.*s' 5 abc 2 abcd 6 3 abcdef
run_case '%*s' -5 abc
run_case '%.*s' -1 abc
run_case '%*s'
run_case '%.*s'

# Signed, unsigned, radix, precision, prefix, padding, and length modifiers.
for conversion in d i u o x X; do
    run_case "%${conversion}\n" 0
    run_case "%${conversion}\n" 42
    run_case "%${conversion}\n" -42
done
run_case '%+d|% d|%05d|%-5d|%+.5d' 7 7 -7 7 7
run_case '%#o|%#x|%#X|%#.0o|%.0x' 9 26 26 0 0
run_case '%08x|%-#8x|%#08x' 26 26 26
run_case '%.0d|%.1d|%.8d|%8.4d' 0 0 23 23
run_case '%hhd|%hd|%ld|%lld|%jd|%zd|%td' 1 2 3 4 5 6 7
run_case '%hhu|%hu|%lu|%llu|%ju|%zu|%tu' 1 2 3 4 5 6 7
run_case '%d|%i|%u|%o|%x' 010 0x10 -1 077 0Xff
run_case '%d|%u|%x' 9223372036854775807 18446744073709551615 18446744073709551615
run_case '%d' 9223372036854775808
run_case '%u' 18446744073709551616
run_case '%d' text
run_case '%d' 12tail
run_case '%d' ''
run_case '%d' "'A"
run_case '%d' '"Z'
run_case '%d' "'Atail"
run_posix '%d' "'Atail"
run_case '%*d' 2147483648 1
run_case '%*d' -2147483649 1
run_case '%.*d' 2147483648 1
run_case '%.*d' -9223372036854775808 1

# Floating conversions, dynamic fields, special values, and bad operands.
for conversion in a A e E f F g G; do
    run_case "%${conversion}\n" 0
    run_case "%${conversion}\n" 3.25
    run_case "%+12.4${conversion}\n" -2.5
done
run_case '%f|%.0f|%#.0f|%010.2f|%-10.2f' 1.25 1.5 1.5 -1.25 1.25
run_case '%e|%E|%g|%G' 0.00125 125000 1.2300 1.23e20
run_case '%f|%f|%f|%f' inf -inf nan NAN
run_case '%*.*g' 12 5 123.456
run_case '%f' nope
run_case '%f' 1.5tail
run_case '%f' "'A"
run_case '%.36Lg|%La\n' 9007199254740993 9007199254740993
run_case '%.36Lg|%La\n' 1.0000000000000000001 1.0000000000000000001
run_case '%.36Lg|%La\n' 1.234567890123456789012345678901234 1.234567890123456789012345678901234
run_case '%.36Lg|%La\n' 1e4000 1e4000
run_case '%La\n' 1e-5000
run_case '%La\n' 0x1p-16494
run_case '%La\n' 0x1p-16495

# Width and precision immediately beyond the former fixed allocation clamp.
run_case '%1048577s' x
run_case '%.1048577d' 1

# GNU indexed arguments, mixed sequential cursors, repetition, and clamping.
run_case '%2$s%1$s\n' 1 2
run_case '%1$s%1$s\n' 1 2
run_case '%s %3$s %s\n' A B C D
run_case '%1$*d\n' 4 1
run_case '%s %s %1$s\n' A B
run_case '%100$*d %s %s %s\n' 4 1
run_case '%1$*2$.*3$d\n' 1 3 2
run_case '%3$*.*d\n' 3 2 1
run_case '%3$*2$.*d\n' 2 3 1
run_case '%3$*.*2$d\n' 3 2 1
run_case '%2$*1$d\n' 4 1
run_case '%2$*d\n' 4 1
run_case '%01$4d\n' 1
run_case '%1$0*2$d\n' 1 4
run_case '%999999999999999999999$s' foo
run_case '%2147483647$s' foo
run_case '%-2$s' A B
run_case '% 2$s' A B
run_case '%$d' 1
run_case '%0x2$s %2$s\n' A B

# Format and %b escapes, Unicode, stop semantics, and malformed escapes.
run_case '\\|\"|\a|\b|\e|\f|\n|\r|\t|\v\n'
run_case '\0\00\000\0000\0123\0777\n'
run_case '\x0\x41\x4a\n'
run_case '\x'
run_case '\u0032\u00e1\U0001f642\n'
run_case '\ud800'
run_case '\U00110000'
run_case 'before\cafter%s' ignored
run_case '%b' 'a\nb\tc'
run_case '%b' '\0\00\000\0000\0123\0777'
run_case '%b' '\x41\u0032\U0001f642'
run_case '%b' 'before\cafter' ignored
run_case '%b' '\x'
run_case '%b%s' 'a\nb' tail
run_case '%1$b|%2$b' 'x\ny' 'z\tq'

# Shell-reusable quoting in C and UTF-8 locales.
run_case '%q\n' '' "'" a 'a b' '~a' 'a~'
run_case '%q\n' "'A" "a'b" 'a"b' 'a$b' 'a\b'
run_case '%q\n' $'a\r' $'\001\047\001'
run_case '%q\n' $'line\nwith\ttabs' $'\177\200'
case_number=$((case_number + 1))
if LC_ALL=C.UTF-8 RBOX_GNU_NATIVE=printf "$runner" printf '%q\n' 'áḃç' $'\302\201' \
    >"$root/result" 2>&1; then pass=$((pass + 1)); else
    printf 'FAIL printf UTF-8 case=%d\n' "$case_number"; sed -n '1,300p' "$root/result"; fail=$((fail + 1)); fi

# Rejected flags, conversions, modifiers, and incomplete directives.
run_case '%'
run_case '%Q' x
run_case '%#d' 1
run_case '%#i' 1
run_case '%#u' 1
run_case '%#s' x
run_case '%#c' x
run_case '%0s' x
run_case '%0c' x
run_case '%.2c' x
run_case '%.*c' -1 x
run_case "%'s" x
run_case "%'x" 1
run_case '%+q' x
run_case '%5q' x
run_case '%.1b' x
run_case '%Lb' x
run_case '%llq' x

# close_stdout parity for buffered data, help, and version output.
compare_full()
{
    local gstatus=0 rstatus=0
    LC_ALL=C "$gnu_printf" "$@" >/dev/full 2>"$root/full.gnu" || gstatus=$?
    LC_ALL=C "$rbox" printf "$@" >/dev/full 2>"$root/full.rbox" || rstatus=$?
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/full.gnu" "$root/full.rbox"; then
        pass=$((pass + 1))
    else
        printf 'FAIL printf /dev/full argv='; printf ' %q' "$@"
        printf ' status=%s/%s\n' "$gstatus" "$rstatus"
        diff -u "$root/full.gnu" "$root/full.rbox" || true
        fail=$((fail + 1))
    fi
}
compare_full '%s' data
compare_full --help
compare_full --version

# Literal numeric padding follows xprintf's streaming shape instead of
# materializing a field-width-sized allocation.
if (ulimit -v 24576; LC_ALL=C "$rbox" printf '%.35000000d' 1 >/dev/null); then
    pass=$((pass + 1))
else
    echo 'FAIL printf bounded 35-MiB numeric precision'
    fail=$((fail + 1))
fi

# Stable randomized format grammar and argument interaction.
formats=('%s' '%s:%s\n' '%c|%5c' '%d' '%+08d' '%-8.4i' '%u' '%#o'
    '%#08x' '%#X' '%f' '%+12.4e' '%-10.3g' '%a' '%*s' '%.*s'
    '%*.*d' '%*.*f' '%b' '%q' '%2$s:%1$s' '%1$*2$.*3$d'
    '%s %3$s %s' '%%:%s' '\u0032:%s\n' '\x41:%b' '%Q' '%#d'
    '%0s' '%.2c' '%' 'literal')
values=('' 0 1 -1 7 -42 010 0x10 3.25 inf nan text 12tail abc
    'a b' "'A" 'x\ny' $'line\nnext' 2147483648 9223372036854775808)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 10
    case $REPLY in
        0) argv+=(--help) ;;
        1) argv+=(--version) ;;
        2) argv+=(--help=x) ;;
        3) argv+=(--) ;;
    esac
    rand_below "${#formats[@]}"; argv+=("${formats[$REPLY]}")
    rand_below 8; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#values[@]}"; argv+=("${values[$REPLY]}"); done
    run_case "${argv[@]}"
done

echo "GNU printf complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
