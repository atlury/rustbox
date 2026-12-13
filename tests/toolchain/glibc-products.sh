#!/usr/bin/env bash
# Run after make, retaining the restricted PATH and an independent reference for section names.
set -euo pipefail
cd "${1:?build directory}"
report=configure.log
if [[ ${GNU_BINUTILS:-} == /usr/local/bin && ! -e /usr/bin/g++ ]]; then
    # This C-only guest must fail both optional C++ probes.
    for level in 11 98; do
        grep -Fx "checking for g++ option to enable C++$level features... unsupported" configure.log
    done
    report=configure.c.log
    grep -Ev '^checking for g\+\+ option to enable C\+\+(11|98) features\.\.\. unsupported$' configure.log >"$report"
fi
if /usr/bin/grep -Ei 'unsupported|not found|cannot |permission denied|: error:|Error [1-9]|Linux errno|^awk:|^bison:|^objdump:|^objcopy:|^readelf:' "$report" build.log; then
    echo 'unexpected build diagnostic' >&2
    exit 1
else
    test "$?" = 1
fi
case $(uname -m) in
    aarch64) grep -F 'checking for variant PCS support... yes' configure.log ;;
    x86_64) grep -F 'checking for linker x86 ISA level support... yes' configure.log ;;
    *) exit 1 ;;
esac
cd obj
for file in libc.a libc.so.6 libc_nonshared.a libc_pic.os.clean elf/ld.so elf/rtld-libc.a math/libm.so linkobj/libc_pic.a intl/plural.c; do
    test -s "$file"
done
# Check generated files even when a command in an upstream pipeline could fail silently.
grep -F 'YYREAD() yylex(&yylval, arg)' intl/plural.c
"${GNU_BINUTILS:-/usr/bin}/objdump" -h libc_pic.os | awk '$2 ~ /\.gnu\.glibc-stub\./ { print "-R", $2 }' >../expected.opts
cmp ../expected.opts libc_pic.opts
# Replay the actual section filter and transform with the staged binaries.
objdump -h libc_pic.os | awk '$2 ~ /\.gnu\.glibc-stub\./ { print "-R", $2 }' >../replay.opts
cmp ../expected.opts ../replay.opts
objcopy @../replay.opts libc_pic.os ../replay.os
"${GNU_BINUTILS:-/usr/bin}/readelf" -SW ../replay.os >../replay.sections
if grep -F '.gnu.glibc-stub.' ../replay.sections; then exit 1; fi
gcc -nostdlib -r ../replay.os -o ../relinked.o
"${GNU_BINUTILS:-/usr/bin}/objdump" -h libc_pic.os.clean >../clean.sections
if grep -F '.gnu.glibc-stub.' ../clean.sections; then exit 1; fi
cat >../probe.c <<'C'
#include <gnu/libc-version.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
static _Thread_local int value = 17;
static void *run(void *arg) {
    if (value != 17) return NULL;
    value += 25;
    *(int *)arg = value;
    return arg;
}
int main(void) {
    int result = 0;
    void *p;
    pthread_t t;
    value = 99;
    if (pthread_create(&t, NULL, run, &result) || pthread_join(t, &p)) return 1;
    if (p != &result || value != 99 || result != 42) return 2;
    puts(gnu_get_libc_version());
    return strcmp(gnu_get_libc_version(), "2.39") != 0;
}
C
# Host cc and development headers, new startup objects, loader and libraries.
gcc -O2 -c ../probe.c -o ../probe.o
common=(-no-pie -nostdlib csu/crt1.o csu/crti.o ../probe.o)
gcc "${common[@]}" -Wl,--dynamic-linker,"$PWD/elf/ld.so" ./libc.so ./libc_nonshared.a -Wl,--as-needed ./elf/ld.so -lgcc csu/crtn.o -o ../dynamic
gcc "${common[@]}" -static -Wl,--start-group ./libc.a -lgcc -lgcc_eh -Wl,--end-group csu/crtn.o -o ../static
./elf/ld.so --inhibit-cache --library-path "$PWD" --list ../dynamic >../loaded
grep -F "libc.so.6 => $PWD/libc.so.6 " ../loaded
./elf/ld.so --inhibit-cache --library-path "$PWD" ../dynamic
../static
echo "dynamic and static pthread and thread-local storage checks passed"
