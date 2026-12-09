#!/bin/sh
# glibc writes two headers across system() calls that install other outputs.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
for applet in awk gawk; do
    printf 'obsolete trailing content\n' >header
    "$binary" "$applet" 'BEGIN {
        print "start" > "header"
        print "other" > "map"
        close("map")
        if (system("mv map map.done") != 0) exit 1
        print "middle" > "header"
        fflush()
        if (system("mv header original; echo replacement >header") != 0) exit 1
        print "end" > "header"
        if (close("header") != 0) exit 1
    }'
    printf 'start\nmiddle\nend\n' >expected
    cmp original expected
    test "$(cat header)" = replacement
    test "$(cat map.done)" = other
    (
        ulimit -n 12
        "$binary" "$applet" 'BEGIN {
            for (pass = 1; pass <= 2; pass++)
                for (i = 0; i < 96; i++) {
                    name = "f" i
                    print pass > name
                    fflush()
                }
            cmd = "printf ready"
            if ((cmd | getline reply) != 1 || reply != "ready") exit 1
            close(cmd)
            cmd = "cat >pipe-result"
            print "body" | cmd
            close(cmd)
        }'
    )
    test "$(cat pipe-result)" = body
    printf '1\n2\n' >expected
    set -- f[0-9]*
    test "$#" -eq 96
    for f do cmp expected "$f"; done
    status=0
    (
        ulimit -n 12
        "$binary" "$applet" 'BEGIN {
            for (i = 0; i < 96; i++) print i > ("f" i)
            if (system("mv f0 saved; echo replacement >f0") != 0) exit 1
            print "stale" > "f0"
        }'
    ) 2>error || status=$?
    test "$status" -eq 2
    grep -q 'errno 116' error
    test "$(cat f0)" = replacement
    test "$(cat saved)" = 0
done

# A failed write while freeing a descriptor must abort the pending child launch.
mkdir limited
cd limited
status=0
diagnostic=$(env --ignore-signal=XFSZ prlimit --nofile=12:12 --fsize=2:2 \
    "$binary" gawk 'BEGIN {
        printf "large" > "f0"
        for (i = 1; i < 8; i++) printf "a" > ("f" i)
        print "q" | "touch queued"
        cmd = "touch child-started; echo ready"
        cmd | getline x
        system("touch continued")
    }
    END { system("touch end-ran") }' 2>&1) || status=$?
test "$status" -eq 2
printf "%s\n" "$diagnostic" | grep -Fqx "awk: fatal: cannot write file \`f0' (errno 27)"
test "$(cat f0)" = la
for name in queued child-started continued end-ran; do test ! -e "$name"; done
