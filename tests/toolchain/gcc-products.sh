#!/usr/bin/env bash
# Check a completed all-gcc and all-target-libgcc build.
set -euo pipefail
cd "${1:?GCC build directory}/obj"
target=$(gcc/xgcc -B"$PWD/gcc/" -dumpmachine)
test -s "$target/libgcc/libgcc.a"
grep -q '^lang.start.encap: .*c.start.encap' gcc/Makefile
compiler=(gcc/xgcc -B"$PWD/$target/libgcc/" -B"$PWD/gcc/")
runtime=$("${compiler[@]}" -print-libgcc-file-name)
echo "libgcc selected by $target: $runtime"
test "$runtime" -ef "$target/libgcc/libgcc.a"
"${compiler[@]}" -dumpfullversion -dumpversion >../version
test "$(cat ../version)" = 14.2.0
cat >../probe.c <<'SRC'
#include <stdio.h>
static unsigned __int128 quotient(unsigned __int128 n, unsigned long d) { return n / d; }
int main(int argc, char **argv) {
    unsigned __int128 n = (unsigned __int128)1 << 90;
    if (quotient(n, (unsigned long)argc + 2) != n / 3) return 1;
    puts(__VERSION__);
    return 0;
}
SRC
"${compiler[@]}" -O2 -static-libgcc -Wl,-Map,../probe.map ../probe.c -o ../probe
grep -Fq "$runtime(" ../probe.map
../probe >../probe.log
cmp ../version ../probe.log
