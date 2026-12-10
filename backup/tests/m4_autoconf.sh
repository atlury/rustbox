#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Require Autoconf to execute the multicall M4 and run its resulting configure script.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir ref trial bin
ln -s "$binary" bin/m4
export LC_ALL=C
cat >ref/configure.ac <<'AC'
AC_INIT([rustbox-probe], [1.0])
AC_CONFIG_SRCDIR([configure.ac])
AC_PROG_CC
AC_CHECK_HEADERS([stdint.h unistd.h])
AC_CHECK_FUNCS([getpid])
AC_OUTPUT
AC
cp ref/configure.ac trial/
(cd ref && M4=$(command -v m4) autoconf)
cd trial
M4="$work/bin/m4" strace -ff -qq -e execve -o trace autoconf
grep -hF "execve(\"$work/bin/m4\"" trace.* | grep -q '= 0$'
cmp configure ../ref/configure
./configure > configure.log
for probe in stdint.h unistd.h getpid; do
    grep -Fqx "checking for $probe... yes" configure.log
done
