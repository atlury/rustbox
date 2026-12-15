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
        grep-multi-file-error) test -s diag || rc=-1 ;;
        cmp-quoted-eof) printf "cmp: EOF on 'c' which is empty\n" >err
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
check gawk-multiline-printf 0 'a="ok"\nb=1\n' "$b/gawk" 'BEGIN { printf "a=\"%s\"\nb=%d\n",
"ok", 1 }'
check gawk-multiline-environ 0 'a="ok"\nb=1 loc=C\n' "$b/gawk" 'BEGIN {
    printf "a=\"%s\"\nb=%d loc=%s\n",
    "ok", 1, ENVIRON["LC_ALL"]
}'
echo abc >a
: >c
check cmp-quoted-eof 1 '' "$b/cmp" a c
echo abc-123 >input
check sed-bre-interval-ere 0 '123:abc\n' "$b/sed" -E -n 's/([a-z]+)-([0-9]+)/\2:\1/p' <input
echo match-here >good
check grep-multi-file-error 2 'good:match-here\n' "$b/grep" match missing-file good
# POSIX.1-2024 grep OPTIONS clauses 5 and 6, including a literal metacharacter.
printf 'a.b\naxb\n\nabababababc\n' >lines
check grep-fixed 0 'a.b\nabababababc\n' "$b/grep" -F -e 'a.b' -e 'abababc' lines
check grep-null 0 'a.b\naxb\n\nabababababc\n' "$b/grep" -F -e '' lines
exit "$failed"
