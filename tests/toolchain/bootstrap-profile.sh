#!/bin/sh
# Linux with a reference shell, sort, cmp and mktemp. Pass the installed bin directory.
# Fixed expectations taken from backup/scripts/run_posix_conformance.py, section 4a-f.
set -eu
export LC_ALL=C
b=$(cd "$1" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
failed=0
check() {
    key=$1 code=$2 out=$3
    shift 3
    rc=0
    "$@" >actual 2>diag || rc=$?
    printf '%b' "$out" >expected
    case $key in
        find-*-comma) sort -o actual actual ;;
        find-bad-*|awk-bad-*|grep-multi-file-error) test -s diag || rc=-1 ;;
        cmp-eof-*) printf "cmp: EOF on %s\n" "$eof" >err
            cmp -s err diag || rc=-1 ;;
        *) test ! -s diag || rc=-1 ;;
    esac
    if test "$rc" = "$code" && cmp -s expected actual; then
        echo "PASS $key"
    else
        echo "FAIL $key"
        cat actual diag
        failed=1
    fi
}
printf '%s\n' "define(\`x',\`y')x" >input
check m4-debug-mode 0 'y\n' "$b/m4" -d <input
printf '%s\n' "m4_define(\`x',\`42')x" >input
check m4-prefix-builtins 0 '42\n' "$b/m4" -P <input
mkdir src
echo '[package]' >Cargo.toml
set -- . -maxdepth 1 -name Cargo.toml -print , -name src -print
check find-opt-level-comma 0 './Cargo.toml\n./src\n' "$b/find" -O2 "$@"
check find-plain-comma 0 './Cargo.toml\n./src\n' "$b/find" "$@"
for level in 0 1 2 3; do
    check find-order-$level 0 'Cargo.toml\nCargo.toml\n' "$b/find" "-O$level" Cargo.toml \
        -print -size +0c -type f -name Cargo.toml -print -false -print
    check find-prune-$level 0 '' "$b/find" "-O$level" src -prune -o -print
done
check find-bad-suffix 1 '' "$b/find" -O2x .
check find-bad-level 1 '' "$b/find" -O65536 .
check gawk-multiline-printf 0 'a="ok"\nb=1\n' "$b/gawk" 'BEGIN { printf "a=\"%s\"\nb=%d\n",
"ok", 1 }'
check gawk-multiline-environ 0 'a="ok"\nb=1 loc=C\n' "$b/gawk" 'BEGIN {
    printf "a=\"%s\"\nb=%d loc=%s\n",
    "ok", 1, ENVIRON["LC_ALL"]
}'
export RB_EQ='left=right' RB_NUM=007 RB_EMPTY=''
check awk-env-map 0 'left=right 1 1 0\nnew 0\n' "$b/awk" 'BEGIN {
    print ENVIRON["RB_EQ"], (ENVIRON["RB_NUM"] == 7), ("RB_EMPTY" in ENVIRON), length(ENVIRON["RB_EMPTY"])
    ENVIRON["RB_EQ"]="new"
    delete ENVIRON["RB_NUM"]
    print ENVIRON["RB_EQ"], ("RB_NUM" in ENVIRON)
}'
check printenv-value 0 'left=right\n' "$b/printenv" RB_EQ
check awk-env-empty 0 '0\n' "$b/env" -i "$b/awk" 'BEGIN {print ("RB_NUM" in ENVIRON)}'
check awk-bad-scalar 2 '' "$b/awk" -v ENVIRON=x 'BEGIN {print 1}'
# glibc versionlist.awk interleaves direct headers and sorted records.
check awk-sort-close 0 '1 {\na\nb\n}\n2 {\na\nb\n}\n' "$b/awk" 'BEGIN {
    cmd="sort -u"
    for (i=1; i<=2; i++) { print i,"{"; print "b\na\nb" | cmd; close(cmd); print "}" }
}'
echo abc >a
: >c
eof="'c' which is empty"
check cmp-eof-empty 1 '' "$b/cmp" a c
printf 'abc\nd' >long
eof="'a' after byte 4, line 1"
check cmp-eof-line 1 '' "$b/cmp" a long
printf 'abc' >'a b'
eof="'a b' after byte 3, in line 1"
check cmp-eof-partial 1 '' "$b/cmp" long 'a b'
eof="'a b' after byte 3"
check cmp-eof-list 1 '' "$b/cmp" -l long 'a b'
check cmp-limit 0 '' "$b/cmp" -n3 long 'a b'
check cmp-quiet 1 '' "$b/cmp" -s long 'a b'
# Exact buffer boundary. The last read from the shorter operand yields zero bytes.
dd if=/dev/zero bs=8191 count=1 >block 2>/dev/null
echo >>block
cat block a >long
eof="'block' after byte 8192, line 1"
check cmp-eof-block 1 '' "$b/cmp" block long
echo abc-123 >input
check sed-bre-interval-ere 0 '123:abc\n' "$b/sed" -E -n 's/([a-z]+)-([0-9]+)/\2:\1/p' <input
echo match-here >good
check grep-multi-file-error 2 'good:match-here\n' "$b/grep" match missing-file good
# POSIX.1-2024 grep OPTIONS clauses 5 and 6, including a literal metacharacter.
printf 'a.b\naxb\n\nabababababc\n' >lines
check grep-fixed 0 'a.b\nabababababc\n' "$b/grep" -F -e 'a.b' -e 'abababc' lines
check grep-null 0 'a.b\naxb\n\nabababababc\n' "$b/grep" -F -e '' lines
exit "$failed"
