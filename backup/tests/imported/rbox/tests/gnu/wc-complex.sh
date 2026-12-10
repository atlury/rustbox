#!/usr/bin/env bash
# GNU Coreutils 9.11 wc parser, count, file-list, locale, and fuzz tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "wc-complex: refusing to run outside the apk.static chroot" >&2; exit 2; }
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=/opt/gnu/coreutils-9.11/bin/wc
iterations=${RBOX_GNU_WC_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260827}
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2
root=$(mktemp -d /tmp/rbox-gnu-wc.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/fixture" "$root/fixture/dir"
printf 'one two\nthree\tfour\nlast' >"$root/fixture/a"
printf 'x\ny\n' >"$root/fixture/b"
: >"$root/fixture/empty"
printf 'a\0b\0empty\0' >"$root/fixture/names"
printf 'a\0missing\0b' >"$root/fixture/names-missing"
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1)); local status=0
    local -a environment=(RBOX_GNU_NATIVE=wc RBOX_GNU_STDIN="${case_input:-/dev/null}")
    [[ -n ${case_fixture:-} ]] && environment+=(RBOX_GNU_FIXTURE="$case_fixture")
    [[ ${case_posix:-0} == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${environment[@]}" "$runner" wc "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        status=$?; printf 'FAIL wc case=%d status=%d argv=' "$case_number" "$status"; printf ' %q' "$@"; printf '\n'
        sed -n '1,420p' "$root/result"; fail=$((fail + 1))
    fi
    unset case_input case_fixture case_posix
}

input_case()
{
    local label=$1 data=$2; shift 2
    printf '%b' "$data" >"$root/input-$case_number-$label"
    case_input="$root/input-$case_number-$label" run_case "$@"
}

# Complete option and diagnostic grammar.
while IFS= read -r spec; do
    read -r -a argv <<<"$spec"; run_case "${argv[@]}"
done <<'EOF'

-c
-m
-l
-w
-L
-cl
-cm
-cLmw
--bytes
--byt
--b
--chars
--cha
--c
--lines
--lin
--l
--words
--wor
--w
--max-line-length
--max
--m
--debug
--deb
--d
--debug -l
--debug -lc
--debug -lm
--files0-from
--files0-from=
--files0-from=-
--files0-from=missing
--files0
--f
--total
--total=auto
--total=au
--total=always
--total=al
--total=only
--total=o
--total=never
--total=n
--total=a
--total=bad
--tot=never
--t=never
--help
--hel
--he
--h
--version
--vers
--ver
--v
--help=x
--version=x
--bytes=x
--unknown
---help
-x
--
-- -c
missing
missing -c
-c missing
missing other third
--files0-from=- operand
EOF
case_posix=1 run_case missing -c
case_posix=1 run_case -c missing

# Counts, control characters, invalid bytes, output order, and EOF behavior.
input_case empty ''
input_case ascii 'one two\nthree\tfour\nlast'
input_case ascii-c 'one two\nthree\tfour\nlast' -c
input_case ascii-m 'one two\nthree\tfour\nlast' -m
input_case ascii-l 'one two\nthree\tfour\nlast' -l
input_case ascii-w 'one two\nthree\tfour\nlast' -w
input_case ascii-L 'one two\nthree\tfour\nlast' -L
input_case all 'one two\nthree\tfour\nlast' -lwmcL
input_case newline '\n\n\n' -lwmcL
input_case spaces '   \t  \n' -lwmcL
input_case controls $'a\rb\fc\vd\te\n' -lwmcL
input_case backspace $'ab\bcd\n' -lwmcL
input_case nul $'a\0b\0 c\n' -lwmcL
input_case high $'a\377b\200 c\n' -lwmcL
input_case incomplete $'a\303 b\342\202' -lwmcL
input_case invalid $'a\300\200b\360\200\200\200 c' -lwmcL
input_case long-tab $'1234567\tx\n12345678\ty' -L
input_case formfeed $'123\f12\n' -L
input_case carriage $'123\r12\n' -L
input_case vertical $'12\v34\n' -L
input_case no-eof 'one two'
input_case binary $'\0\1\2\3\4\5\6\7\n' -lwmcL

# Operands, totals, list sources, missing/empty names, quoting, and sparse data.
while IFS= read -r spec; do
    read -r -a argv <<<"$spec"; case_fixture="$root/fixture" run_case "${argv[@]}"
done <<'EOF'
a
a b
-c a b
-m a b
-lwmcL a b
--total=auto a
--total=always a
--total=only a
--total=never a
--total=auto a b
--total=always a b
--total=only a b
--total=never a b
a missing b
missing missing
dir
a dir
--files0-from=names
-c --files0-from=names
--total=never --files0-from=names
--total=only --files0-from=names
--files0-from=names-missing
--files0-from=empty
EOF
printf 'a\0b\0' >"$root/list-input"; case_input="$root/list-input" case_fixture="$root/fixture" run_case --files0-from=-
printf '\0a\0\0' >"$root/list-empty"; case_input="$root/list-empty" case_fixture="$root/fixture" run_case --files0-from=-
printf -- '-\0' >"$root/list-minus"; case_input="$root/list-minus" case_fixture="$root/fixture" run_case --files0-from=-
printf 'a\0missing\0b' >"$root/list-missing"; case_input="$root/list-missing" case_fixture="$root/fixture" run_case --files0-from=-
printf 'newline\nname' >"$root/fixture/newline
name"
printf 'newline\nname\0' >"$root/list-newline"; case_input="$root/list-newline" case_fixture="$root/fixture" run_case --files0-from=-
truncate -s 1073741824 "$root/fixture/sparse"
case_fixture="$root/fixture" run_case -c sparse empty

# Locale paths: valid multibyte characters, widths, combining characters,
# nonbreaking spaces, malformed sequences, and POSIXLY_CORRECT word rules.
locale_case()
{
    case_number=$((case_number + 1)); local locale=$1 data=$2; shift 2
    printf '%b' "$data" >"$root/locale-input"
    local gs=0 rs=0
    env -i LC_ALL="$locale" LOCPATH=/usr/lib/locale TZ=UTC0 "$gnu" "$@" <"$root/locale-input" >"$root/g" 2>"$root/ge" || gs=$?
    env -i LC_ALL="$locale" LOCPATH=/usr/lib/locale TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=wc "$rbox" wc "$@" <"$root/locale-input" >"$root/r" 2>"$root/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/g" "$root/r" && cmp -s "$root/ge" "$root/re"; then pass=$((pass + 1));
    else echo "FAIL wc locale=$locale argv=$*"; diff -u "$root/g" "$root/r" || true; diff -u "$root/ge" "$root/re" || true; fail=$((fail + 1)); fi
}
locale_case C.UTF-8 'é中\n' -m
locale_case C.UTF-8 'é中\n' -c
locale_case C.UTF-8 'é中\n' -L
locale_case C.UTF-8 $'e\314\201\n中x\n' -lwmcL
locale_case C.UTF-8 $'a\302\240b\n' -w
locale_case C.UTF-8 $'a\342\200\207b\n' -w
locale_case C.UTF-8 $'a\303 b\n' -lwmcL
locale_case C.UTF-8 $'\360\237\230\200x\n' -L

# The configured single-byte path still maps bytes with btoc32 when building
# wc_isspace, so its GNU nonbreaking-space extension is observable even when
# the requested locale is unavailable in the isolated chroot.
locale_case C $'a\240b\n' -w
case_number=$((case_number + 1))
printf 'a\240b\n' >"$root/locale-posix-input"
gnu_status=0 rbox_status=0
env -i LC_ALL=C LOCPATH=/usr/lib/locale POSIXLY_CORRECT=1 TZ=UTC0 "$gnu" -w \
    <"$root/locale-posix-input" >"$root/g" 2>"$root/ge" || gnu_status=$?
env -i LC_ALL=C LOCPATH=/usr/lib/locale POSIXLY_CORRECT=1 TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=wc \
    "$rbox" wc -w <"$root/locale-posix-input" >"$root/r" 2>"$root/re" || rbox_status=$?
if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/g" "$root/r" && cmp -s "$root/ge" "$root/re"; then
    pass=$((pass + 1))
else
    echo "FAIL wc single-byte POSIX nonbreaking-space"
    diff -u "$root/g" "$root/r" || true; diff -u "$root/ge" "$root/re" || true
    fail=$((fail + 1))
fi

# Exact close_stdout behavior for normal, help, and version output.
if [[ -c /dev/full ]]; then
    for spec in '-l' '--help' '--version'; do
        case_number=$((case_number + 1)); read -r -a argv <<<"$spec"
        gnu_status=0 rbox_status=0
        "$gnu" "${argv[@]}" <"$root/fixture/a" >/dev/full 2>"$root/gnu-write.err" || gnu_status=$?
        _RBOX_TEST_NATIVE_COREUTILS=wc "$rbox" wc "${argv[@]}" \
            <"$root/fixture/a" >/dev/full 2>"$root/rbox-write.err" || rbox_status=$?
        if [[ $gnu_status == "$rbox_status" ]] && cmp -s "$root/gnu-write.err" "$root/rbox-write.err"; then
            pass=$((pass + 1))
        else
            echo "FAIL wc write-error argv=$spec statuses=$gnu_status/$rbox_status"
            diff -u "$root/gnu-write.err" "$root/rbox-write.err" || true
            fail=$((fail + 1))
        fi
    done
fi

# Stable randomized C-locale option combinations and arbitrary input bytes.
options=(-c -m -l -w -L -cl -cm -lm -lw -cLmw --bytes --chars --lines
    --words --max-line-length --debug --total=auto --total=always
    --total=only --total=never --total=a --total=bad --help --version
    --help=x --bytes=x --unknown -x --)
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
for ((iteration=1; iteration<=iterations; iteration++)); do
    : >"$root/fuzz-input"; rand_below 513; byte_count=$REPLY
    for ((index=0; index<byte_count; index++)); do
        rand_below 16
        case $REPLY in 0|1) printf ' ';; 2) printf '\t';; 3|4) printf '\n';; 5) printf '\0';; 6) printf '\r';; 7) printf '\f';; 8) printf '\v';; 9) printf '\377';; 10) printf '\200';; 11) printf 'a';; 12) printf 'Z';; 13) printf '7';; 14) printf '.';; 15) printf '\b';; esac
    done >"$root/fuzz-input"
    argv=(); rand_below 9; option_count=$REPLY
    for ((index=0; index<option_count; index++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; ((REPLY == 0)) && case_posix=1
    case_input="$root/fuzz-input" run_case "${argv[@]}"
done

deterministic=$((pass + fail - iterations))
echo "GNU wc complex: $pass pass, $fail fail, deterministic=$deterministic, seed=$seed, fuzz=$iterations"
((fail == 0))
