#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the default native linker script from an out-of-tree binutils build.
set -eu
build=$(realpath "${1:?binutils build directory required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
ln -s "$build/ld/ld-new" ld
printf '%s\n' 'extern int status(void); int main(void) { return status(); }' >main.c
printf '%s\n' 'int status(void) { return 37; }' >status.c
for unit in main status; do
    "${CC:-cc}" -S "$unit.c" -o "$unit.s"
    "$build/gas/as-new" "$unit.s" -o "$unit.o"
done
"$build/binutils/ar" crs libstatus.a status.o
"$build/binutils/ranlib" libstatus.a
"$build/binutils/nm-new" -s libstatus.a | grep -Fq 'status in status.o'
strace -f -qq -e trace=execve -o link.trace \
    "${CC:-cc}" -B"$work/" main.o libstatus.a -o probe
grep -F "execve(\"$work/ld\"" link.trace | grep -q '= 0$'
"$build/binutils/readelf" -h probe | grep -q 'ELF64'
rc=0
./probe || rc=$?
test "$rc" -eq 37
