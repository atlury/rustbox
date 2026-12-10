#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
printf 'visible\n' >expected
for path in missing/state /dev/full; do
    status=0
    "$binary" m4 -F "$path" <expected >out 2>err || status=$?
    test "$status" -eq 1
    cmp expected out
    case $path in
        /dev/full) printf '%s\n' 'm4: unable to create frozen state: No space left on device' ;;
        *) printf '%s\n' "m4: cannot open \`$path': No such file or directory" ;;
    esac >expected-err
    cmp expected-err err
done
printf 'keep existing file\n' >original
for code in 0 7; do
    cp original state
    status=0
    printf 'visible\nm4exit(%s)' "$code" | "$binary" m4 -F state >out 2>err || status=$?
    test "$status" -eq "$code"
    test ! -s err
    cmp expected out
    cmp original state
done
for active in 0 1 45 -3 -2147483648; do
    printf 'divert(1)one\ndivert(8)eight\ndivert(%s)' "$active" |
        "$binary" m4 -F state >out 2>err
    test ! -s out && test ! -s err
    printf 'errprint(divnum)divert(0)' | "$binary" m4 -R state >out 2>err
    printf '%s' "$active" >expected-err
    cmp expected-err err
    printf 'one\neight\n' >expected-body
    cmp expected-body out
done
status=0
printf 'visible\n' | "$binary" m4 -F /dev/full >both 2>&1 || status=$?
test "$status" -eq 1
printf 'visible\nm4: unable to create frozen state: No space left on device\n' >expected-both
cmp expected-both both
