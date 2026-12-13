#!/usr/bin/env bash
# Use the installed linker script, headers, start files, libraries and loader.
set -euo pipefail
cd "${1:?build directory}"
if /usr/bin/grep -Ei 'unsupported|not found|cannot |permission denied|: error:|Error [1-9]|Linux errno|^awk:|^bison:|^objdump:' install.log; then
    echo 'unexpected installation diagnostic' >&2
    exit 1
fi
root=$PWD/sysroot
lib=$root/usr/lib64
case $(uname -m) in
    aarch64) loader=$root/lib/ld-linux-aarch64.so.1; format=elf64-littleaarch64 ;;
    x86_64) loader=$root/lib64/ld-linux-x86-64.so.2; format=elf64-x86-64 ;;
    *) exit 1 ;;
esac
grep -Fx "OUTPUT_FORMAT($format)" "$lib/libc.so"
grep -Fx "OUTPUT_FORMAT($format)" "$lib/libm.so"
test -s "$root/usr/include/gnu/stubs.h"
# GNU objdump supplies an independent list of the stubs in the archive.
"${GNU_BINUTILS:-/usr/bin}/objdump" -h "$lib/libc.a" | awk '$2 ~ /^\.gnu\.glibc-stub\./ {sub(/^\.gnu\.glibc-stub\./, "", $2); print "#define __stub_" $2}' | sort -u >expected.stubs
grep -h '^#define __stub_' "$root"/usr/include/gnu/stubs-*.h | sort -u >installed.stubs
test -s expected.stubs
cmp expected.stubs installed.stubs
gcc --sysroot="$root" -O2 -c probe.c -o installed.o
common=(--sysroot="$root" -nostdlib -no-pie -L"$lib" "$lib/crt1.o" "$lib/crti.o" installed.o)
gcc "${common[@]}" -Wl,--dynamic-linker,"$loader" -lc -lgcc "$lib/crtn.o" -o installed-dynamic
gcc "${common[@]}" -static -Wl,--start-group -lc -lgcc -lgcc_eh -Wl,--end-group "$lib/crtn.o" -o installed-static
"$loader" --inhibit-cache --library-path "$root/lib64" --list ./installed-dynamic >installed.loaded
grep -F "libc.so.6 => $root/lib64/libc.so.6 " installed.loaded
"$loader" --inhibit-cache --library-path "$root/lib64" ./installed-dynamic
./installed-static
echo 'installed glibc header, linker script, dynamic and static checks passed'
