#!/usr/bin/env bash
# Differential transcription of GNU Coreutils 9.11 tests/tr/tr.pl and tr-case-class.sh.
# Copyright (C) 2008-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
[[ -x $runner ]] || exit 2
fixture=$(mktemp -d /tmp/rbox-gnu-tr-original.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
pass=0 fail=0
check() {
    local input=$1; shift; printf '%b' "$input" >"$fixture/input"
    if RBOX_GNU_NATIVE=tr RBOX_GNU_STDIN="$fixture/input" "$runner" tr "$@" >"$fixture/log" 2>&1; then pass=$((pass+1)); else
        fail=$((fail+1)); printf 'FAIL original tr input=%q argv=' "$input"; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
}

check abcd abcd '[]*]'; check abc abc '[%*]xyz'; check abc '' '[.*]'
check abcde -t abcd xy; check abcde abcd xy; check abcde abcd 'x[y*]'
check abcdefghijklmnop -s a-p '%[.*]$'; check abcdefghijklmnop -s a-p '[.*]$'; check abcdefghijklmnop -s a-p '%[.*]'
check aabbcc -s '[a-z]'; check aabbcc -s '[a-c]'; check aabbcc -s '[a-b]'; check aabbcc -s '[b-c]'
check '\0\0a\1\1b\2\2\2c\3\3\3d\4\4\4\4e\5\5' -s '[\0-\5]'
check '[[[[[[[]]]]]]]]' -d '[=[=]'; check '[[[[[[[]]]]]]]]' -d '[=]=]'
check 0123456789acbdefABCDEF -d '[:xdigit:]'; check w0x1y2z3456789acbdefABCDEFz -d '[:xdigit:]'
check 0123456789 -d '[:digit:]'; check a0b1c2d3e4f5g6h7i8j9k -d '[:digit:]'
check abcdefghijklmnopqrstuvwxyz -d '[:lower:]'; check ABCDEFGHIJKLMNOPQRSTUVWXYZ -d '[:upper:]'
check abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ -d '[:lower:][:upper:]'
check abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ -d '[:alpha:]'
check abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -d '[:alnum:]'
check .abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789. -d '[:alnum:]'
check .abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789. -ds '[:alnum:]' .
check 'The big black fox jumped over the fence.' -cs '[:alnum:]' '\n'
check 'The big black fox jumped over the fence.' -cs '[:alnum:]' '[\n*]'
check aabbaa -ds b a; check ZZ0123456789acbdefABCDEFZZ -ds '[:xdigit:]' Z
check '\300\301\377\345\345\350\345' -ds '\350' '\345'
check abcdefghijklmnop -s abcdefghijklmn '[:*016]'; check 'abc $code' -d a-z
check 'a.b.c $$$$code\\' -ds a-z '$.'; check abc a-a z
check '' a ''; check abcxyzABCXYZ '[:lower:]' '[:upper:]'; check abcxyzABCXYZ '[:upper:]' '[:lower:]'
check 'a=c' 'a[=*2][=c=]' xyyz; check ':1239' '[:*3][:digit:]' a-m
check abc 'a[b*512]c' '1[x*]2'; check abc 'a[b*513]c' '1[x*]2'; check '' '[b*08]' '[x*]'
check bcd '[b*010]cd' '[a*7]BC[x*]'; check abc-z 'a\-z' A-Z; check 'a\055b' 'a\055b' def
check '\\' '\' x; check '' -cs '[:upper:]' 'X[Y*]'; check '' -cs '[:cntrl:]' 'X[Y*]'
check AMZamz123.-+AMZ -cs '[:upper:]' '[X*]'; check '' -cs '[:upper:][:digit:]' '[Z*]'
check amzAMZ123.-+amz -dcs '[:lower:]' n-rs-z
check .ZABCDEFGzabcdefg.0123456788899.GG -ds '[:xdigit:]' '[:alnum:]'
check '' -dcs '[:alnum:]' '[:digit:]'; check '' -dc '[:lower:]'; check '' -dc '[:upper:]'
check '' '[==]' x; check '' '[::]' x; check abcd abc '[b*\9]'; check abcd abc '[b*0]'
check abcd abc '[b*00000000000000000000]'; check abcd -c '[a*65536]\n' '[b*]'
check abcd -C '[a*65536]\n' '[b*]'; check aha ah -H; check abc -c a '[b*256]'
check abc '[:fooclass:]' x

# tr-case-class.sh C-locale extension and alignment cases.
check 'abcdefghijklmnopqrstuvwxyz\n' '[:lower:]' 0-9
check 'abcdefghijklmnopqrstuvwxyz\n' '[:lower:][:lower:]' '[:upper:]0-9'
check '' 'A-Z[:lower:]' 'a-y[:upper:]'; check '' '[:upper:][:lower:]' 'a-y[:upper:]'
check '' 'A-Y[:lower:]' 'a-z[:upper:]'; check '' 'A-Z[:lower:]' '[:lower:][:upper:]'
check '' 'A-Z[:lower:]' '[:lower:]A-Z'; check '' '[:upper:][:lower:]' 'a-z[:upper:]'
check '' '[:upper:][:lower:]' '[:upper:]a-z'; check '' '[:upper:] ' '[:lower:]'
check '#$%123abcABC\n' '[:lower:]' '[.*]'; check '#$%123abcABC\n' '[:upper:]' '[.*]'
check 'abc.\n' '[:lower:].' '[:upper:]x'; check '' -c '[:upper:]\000-\370' '[:lower:]'

echo "GNU tr original: $pass pass, $fail fail"
((fail==0))
