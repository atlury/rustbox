#!/bin/bash
# Run under Bash in a Linux developer guest, with staged commands first on PATH.
set -euo pipefail
export LC_ALL=C
(
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cd "$work"
    printf '\000\377\001\377' >want
    awk 'BEGIN { printf "%c%c%c%c", 256, -1, 257, -257 }' >got
    cmp want got
    printf '\377' >want
    awk -v x=$'\\\xff' 'BEGIN { if (length(x)!=1) exit 1; printf "%s", x }' >got
    cmp want got
    echo AWK_BYTES_PASS
    for n in 9007199254740992 18446744073709551616; do
        test "$(jq -nc "[1,2] | [has($n), .[$n], .[-$n], .[-$n:$n], .[$n:]]")" = '[false,null,null,[1,2],[]]'
        test "$(jq -nr "\"abc\"[0:$n]")" = abc
    done
    echo JQ_BOUNDS_PASS
    for arg in -n=512 -n512 --nofile=512; do
        test "$(prlimit "$arg" bash -c 'ulimit -Sn; ulimit -Hn')" = $'512\n512'
    done
    echo LIMIT_PASS
    printf 'old\n' >source
    printf 'saved\n' >output
    printf '%s\n' '--- a/input' '+++ b/input' '@@ -1 +1 @@' '-old' '+new' >change
    ln -s source input
    for out in - output; do
        for flag in --dry-run --batch; do
            if patch -s -p1 "$flag" -o "$out" <change >got 2>error; then exit 1; fi
            test ! -s got && test -s error || exit 1
            test "$(<output)" = saved
        done
    done
    test -L input
    mv -f source input
    test "$(patch -s -p1 -o - <change)" = new
    patch -s -p1 -o output <change
    test "$(<output)" = new
    test "$(<input)" = old
    echo PATCH_OUTPUT_PASS
    truncate -s 8M empty.img
    printf '\x12\x34\x56\x78' | dd of=empty.img bs=1 seek=440 conv=notrunc
    printf '\0\0\0\0\x05\0\0\0\0\x08\0\0\0\x20\0\0' | dd of=empty.img bs=1 seek=446 conv=notrunc
    for offset in 510 1049086; do
        printf '\x55\xaa' | dd of=empty.img bs=1 seek=$offset conv=notrunc
    done
    sfdisk -d empty.img >dump
    grep -q 'type=5' dump
    if grep -q 'empty.img5' dump; then exit 1; fi
    fdisk -l empty.img >listing
    blkid empty.img >tags
    grep -q 'PTTYPE="dos"' tags
    echo EMPTY_EBR_PASS
)
