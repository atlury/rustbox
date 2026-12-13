#!/bin/sh
# Supply an Autoconf data directory containing its GNU frozen state and m4sugar.
set -eu
export LC_ALL=C
bin=$(realpath "${1:?installed bin directory}")
data=$(realpath "${2:?Autoconf data directory}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat >configure.ac <<'AC'
AC_INIT([rustbox-probe], [1.2])
AC_CONFIG_SRCDIR([configure.ac])
AC_PROG_CC
AC_CHECK_HEADERS([stdint.h unistd.h])
AC_CHECK_FUNCS([memmove])
AC_OUTPUT
AC
expand() {
    "$1" --gnu --nesting-limit=1024 --debug=aflq --fatal-warning --debugfile="$2.trace" \
        --trace=AC_INIT --trace=AC_OUTPUT -I "$data" -R "$data/autoconf/autoconf.m4f" configure.ac >"$2.out"
}
test ! "$bin/m4" -ef /usr/bin/m4
expand /usr/bin/m4 gnu
expand "$bin/m4" rb
cmp gnu.trace rb.trace
cmp gnu.out rb.out
wc -c rb.out rb.trace
M4="$bin/m4" autoconf -f -o configure
sh -n configure
sh ./configure --version >version
grep 'rustbox-probe configure 1.2' version
sh ./configure >results
grep 'checking for memmove.*yes' results
