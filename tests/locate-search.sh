#!/bin/sh
# Usage on Linux: sh tests/locate-search.sh /absolute/path/to/usr/bin
set -eu
bin=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
# Reuse eleven prefix bytes, then reset the prefix on the last record.
printf '\000LOCATE02\000\000/usr/Upper/Item.A\000\013ITEM.b\000\000\377a\000\000iTeM.c\000\365/tmp/END\000' >db
query() {
    printf '%b' "$1" >want
    shift
    "$bin/locate" -d db "$@" >got
    cmp want got
}
items='/usr/Upper/Item.A\n/usr/Upper/ITEM.b\n/usr/Upper/iTeM.c\n'
query "$items" -i item
query "$items" -ir 'itEm\.'
query '/usr/Upper/Item.A\n/usr/Upper/iTeM.c\n' -ib 'item.[AC]'
query '/usr/Upper/\0377a\000' -i0 "$(printf '\377A')"
query '/usr/Upper/ITEM.b\n' -iA pper 'item.b'
query '/usr/Upper/Item.A\n/tmp/END\n' -i '.a' end
query '5\n' -c ''
query '2\n' -ic -l 2 'ITEM'
query '1\n' -c ITEM
query '4\n' -c /usr/
if "$bin/locate" -d db -c missing >got; then exit 1; else test "$?" = 1; fi
test "$(cat got)" = 0
