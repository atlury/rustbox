#!/bin/sh
# glibc versionlist.awk interleaves library headers and explicitly closed sort pipes.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
for applet in awk gawk; do
    "$binary" "$applet" 'BEGIN {
        cmd = "sort -u"
        for (i = 1; i <= 2; ++i) {
            print i, "{"
            printf "z\na\na\n" | cmd
            close(cmd)
            print "}"
        }
    }' >actual
    printf '1 {\na\nz\n}\n2 {\na\nz\n}\n' >expected
    cmp expected actual

    status=0
    "$binary" "$applet" 'BEGIN {
        print "header"
        print "pending" | "cat >other-output"
        cmd = "cat >child-output"
        print "body" | cmd
        close(cmd)
    }' >/dev/full 2>error || status=$?
    test "$status" -eq 2
    grep -q 'write error' error
    test ! -e child-output
    test ! -e other-output
done
