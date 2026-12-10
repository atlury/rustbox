#!/usr/bin/env bash
# GNU Coreutils 9.11 stty grammar, PTY behavior, and seeded flag fuzz.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 TERM=dumb
root=$(mktemp -d /tmp/rbox-gnu-stty.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
if [[ -n ${RBOX_GNU_STTY_PTY:-} ]]; then
    pty=$RBOX_GNU_STTY_PTY
else
    [[ -f /etc/apk/repositories && ! -e /proc/self/status ]] || {
        echo "stty-complex: requires the apk.static chroot with proc unmounted" >&2
        exit 2
    }
    rustc --edition=2024 -C opt-level=2 -o "$root/pty" /src/tests/gnu/stty-pty.rs -l util
    pty=$root/pty
fi
if ! RBOX_GNU_STTY_NO_STATE=1 "$pty" /bin/bash -c 'exit 0'; then
    echo "stty-complex: PTY harness cannot create a controlling terminal" >&2
    exit 2
fi
mkdir "$root/native"
ln -s "${RBOX_GNU_RBOX:-/src/target/release/rbox}" "$root/native/stty"
gnu=${RBOX_GNU_STTY:-/opt/gnu/coreutils-9.11/bin/stty}
native=$root/native/stty
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
iterations=${RBOX_GNU_STTY_FUZZ_ITERATIONS:-1000}
RANDOM=$((seed & 32767))
pass=0 fail=0 cases=0
run_case()
{
    cases=$((cases+1))
    set +e
    RBOX_GNU_STTY_STATE="$gnu" "$pty" "$gnu" "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    RBOX_GNU_STTY_STATE="$gnu" _RBOX_TEST_NATIVE_COREUTILS=stty \
        "$pty" "$native" "$@" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass+1))
    else
        fail=$((fail+1)); printf 'FAIL stty case=%d status=%d/%d argv=' "$cases" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'; diff -u "$root/g.out" "$root/r.out" || :; diff -u "$root/g.err" "$root/r.err" || :
    fi
}

run_case -g; run_case -a; run_case; run_case speed; run_case size
run_case --help; run_case --version
run_case --all; run_case --save; run_case --file=/dev/tty -g
run_case -F/dev/tty -a; run_case -F /dev/tty speed
run_case --a; run_case --s; run_case --f=/dev/tty -g
run_case -ag; run_case --all --save; run_case ---debug cs5
run_case -aF/dev/null; run_case -agF/dev/null; run_case -Fa
run_case -az; run_case -aF; run_case -gagFork
run_case -F --help; run_case --file --help; run_case --file
run_case -- raw; run_case -- -echo; run_case -- nonsense
run_case raw; run_case -raw; run_case cooked; run_case -cooked; run_case sane
run_case cbreak; run_case -cbreak; run_case -echo; run_case echo
run_case parenb parodd cs7 cstopb hupcl clocal crtscts cmspar
run_case -parenb -parodd cs8 -cstopb -hupcl -clocal -crtscts -cmspar
run_case ignbrk -brkint ignpar parmrk inpck istrip inlcr igncr -icrnl -ixon ixoff iuclc ixany -imaxbel iutf8
run_case opost olcuc ocrnl onlcr onocr onlret ofill ofdel nl1 cr3 tab2 bs1 vt1 ff1
run_case -isig -icanon -iexten -echo -echoe -echok -echonl -noflsh -xcase -tostop -echoprt -echoctl -echoke -flusho -extproc
run_case evenp; run_case -evenp; run_case oddp; run_case -oddp; run_case nl; run_case -nl
run_case ek; run_case pass8; run_case -pass8; run_case litout; run_case -litout
run_case decctlq; run_case -decctlq; run_case tabs; run_case -tabs; run_case lcase; run_case -lcase; run_case crt; run_case dec
run_case intr '^C' quit '^\' erase '^?' kill '^U' eof '^D' eol undef eol2 '^-'
run_case start '^Q' stop '^S' susp '^Z' rprnt '^R' werase '^W' lnext '^V' discard '^O'
run_case -icanon min 7 time 3; run_case rows 036 columns 0x64
run_case 9600; run_case 134.5; run_case 134.5001; run_case exta
run_case ispeed '  +9600'; run_case ispeed 9600.49; run_case ispeed 9600.50
run_case ispeed 9599.51; run_case ispeed '  9600.'
run_case ispeed ''; run_case ispeed .5; run_case ispeed .6
run_case ispeed 4294967295; run_case ospeed 4294967295
run_case ispeed 4294967296; run_case ispeed 18446744073709551615.6
run_case ispeed 19200 ospeed 38400; run_case -drain -echo drain echo
run_case -a echo; run_case -g raw; run_case -parenb; run_case cs8
run_case min; run_case rows; run_case nonsense; run_case 12345; run_case intr 999; run_case rows -1
run_case rows bad ispeed 4294967295
run_case columns -1 eol2 999; run_case columns bad min 999
run_case rows 65536; run_case columns 2147483647; run_case columns 2147483648

run_output_failure()
{
    cases=$((cases+1))
    [[ -c /dev/full ]] || { echo 'stty-complex: /dev/full must be a character device' >&2; exit 2; }
    set +e
    LC_ALL=C RBOX_GNU_STTY_NO_STATE=1 "$pty" "$gnu" "$@" \
        >/dev/full 2>"$root/g.err"; gs=$?
    LC_ALL=C RBOX_GNU_STTY_NO_STATE=1 _RBOX_TEST_NATIVE_COREUTILS=stty \
        "$pty" "$native" "$@" >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass+1))
    else
        fail=$((fail+1)); printf 'FAIL stty stdout-full case=%d status=%d/%d argv=' "$cases" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'; diff -u "$root/g.err" "$root/r.err" || :
    fi
}
run_output_failure
run_output_failure -a
run_output_failure -g
run_output_failure speed
run_output_failure size
run_output_failure --help
run_output_failure --version

run_locale_case()
{
    locale=$1
    shift
    cases=$((cases+1))
    set +e
    LC_ALL="$locale" RBOX_GNU_STTY_STATE="$gnu" "$pty" "$gnu" "$@" \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    LC_ALL="$locale" RBOX_GNU_STTY_STATE="$gnu" _RBOX_TEST_NATIVE_COREUTILS=stty \
        "$pty" "$native" "$@" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass+1))
    else
        fail=$((fail+1)); printf 'FAIL stty locale=%s case=%d status=%d/%d argv=' "$locale" "$cases" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'; diff -u "$root/g.out" "$root/r.out" || :; diff -u "$root/g.err" "$root/r.err" || :
    fi
}
run_locale_case C.UTF-8 ispeed bad
run_locale_case C.UTF-8 ispeed "a'b"
run_locale_case C.UTF-8 ispeed 'é'
run_locale_case C.UTF-8 ispeed
run_locale_case C.UTF-8 -F 'é' -a

bools=(parenb parodd cmspar hupcl cstopb cread clocal crtscts ignbrk brkint ignpar parmrk inpck istrip inlcr igncr icrnl ixon ixoff iuclc ixany imaxbel iutf8 opost olcuc ocrnl onlcr onocr onlret ofill ofdel isig icanon iexten echo echoe echok echonl noflsh xcase tostop echoprt echoctl echoke flusho extproc drain)
values=(cs5 cs6 cs7 cs8 nl0 nl1 cr0 cr1 cr2 cr3 tab0 tab1 tab2 tab3 bs0 bs1 vt0 vt1 ff0 ff1)
combos=(evenp oddp nl cbreak pass8 litout decctlq tabs lcase raw cooked sane ek crt dec)
speeds=('' ' ' .5 .6 0 50 134 134.5 134.5001 9600 9600.49 9600.50 12345 4000000 4294967295 4294967296 18446744073709551615 18446744073709551615.6 bad)
controls=(intr quit erase kill eof eol eol2 start stop susp rprnt werase lnext discard min time)
control_values=('^C' '^?' '^-' undef a '' 0 255 256 999)
dimensions=(0 1 036 0x64 65535 65536 -1 bad)
for ((round=0;round<iterations;round++)); do
    argv=()
    for ((j=0;j<1+RANDOM%12;j++)); do
        case $((RANDOM%7)) in
            0|1) x=${bools[RANDOM%${#bools[@]}]}; ((RANDOM%2)) && argv+=("$x") || argv+=("-$x") ;;
            2) argv+=("${values[RANDOM%${#values[@]}]}") ;;
            3) x=${combos[RANDOM%${#combos[@]}]}; if [[ $x == sane || $x == ek || $x == crt || $x == dec ]]; then argv+=("$x"); else ((RANDOM%2)) && argv+=("$x") || argv+=("-$x"); fi ;;
            4) x=ispeed; ((RANDOM%2)) && x=ospeed; argv+=("$x" "${speeds[RANDOM%${#speeds[@]}]}") ;;
            5) argv+=("${controls[RANDOM%${#controls[@]}]}" "${control_values[RANDOM%${#control_values[@]}]}") ;;
            6) x=rows; ((RANDOM%2)) && x=columns; argv+=("$x" "${dimensions[RANDOM%${#dimensions[@]}]}") ;;
        esac
    done
    run_case "${argv[@]}"
done
printf 'stty complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail==0))
