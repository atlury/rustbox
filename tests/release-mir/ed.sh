#!/bin/sh
# Pass the installed ed path inside a Linux guest.
set -eu
editor=$1
check() {
    got=$(printf '%b\n' "$1" | "$editor" -s)
    want=$(printf '%b' "$2")
    [ "$got" = "$want" ] || { printf 'expected <%s>, got <%s>\n' "$want" "$got" >&2; exit 1; }
}
check 'a\na\nb\nc\n.\n1,3i\nX\n.\n.=\n%p\nQ' '3\na\nb\nX\nc'
check 'a\na\nb\n.\n1j\n.=\nu\n=\nQ' '2\n0'
check 'a\na\nb\n.\n1a\n.\n.=\n0i\n.\n.=\nu\n=\nQ' '1\n1\n0'
check 'a\na\nb\n.\n0c\nX\n.\n%p\nQ' 'X\nb'
