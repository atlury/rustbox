#!/bin/sh
# Exercise the ELF queries that glibc configure uses to enable multi-arch.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
cat >probe.c <<'EOF'
static int body(void) { return 0; }
static int (*resolve(void))(void) { return body; }
int indirect(void) __attribute__((ifunc("resolve"), visibility("hidden")));
int (*pointers[])(void) = { indirect, body };
EOF
"${CC:-cc}" -fPIC -c probe.c -o probe.o
"${CC:-cc}" -nostdlib -shared probe.o -o probe.so
"$binary" readelf -s probe.o >symbols
awk '$4 == "IFUNC" && $NF == "indirect" { found = 1 } END { exit !found }' symbols
awk '$4 == "FUNC" && $NF == "body" { found = 1 } END { exit !found }' symbols
"$binary" readelf -Wr probe.so >relocs
grep -Eq 'R_(AARCH64|X86_64)_IRELATIVE([[:space:]]|$)' relocs
grep -Eq 'R_(AARCH64|X86_64)_RELATIVE([[:space:]]|$)' relocs
