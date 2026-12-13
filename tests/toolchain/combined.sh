#!/bin/bash
# Link the two existing product probes together using only the staged target tools.
set -euo pipefail
stage=$(realpath "${1:?Rustbox bin}")
cc=$(realpath "${2:?GCC DESTDIR}")/usr/local/bin/gcc
tools=$(realpath "${3:?binutils build or installation}")
if [[ ${8:-} == --installed ]]; then
    tools=$tools/usr/local/bin
    assembler=$tools/as linker=$tools/ld ar=$tools/ar readelf=$tools/readelf
else
    assembler=$tools/obj/gas/as-new linker=$tools/obj/ld/ld-new
    ar=$tools/obj/binutils/ar readelf=$tools/obj/binutils/readelf
fi
root=$(realpath "${4:?glibc sysroot}")
gcc_probe=$(realpath "${5:?GCC probe.c}")
libc_probe=$(realpath "${6:?glibc probe.c}")
mkdir "${7:?new output directory}"
cd "$7"
export PATH=$stage LC_ALL=C TMPDIR=$PWD
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH LD_LIBRARY_PATH LD_PRELOAD
lib=$root/usr/lib64
loader=$root/usr/bin/ld.so
runtime=$("$cc" -print-libgcc-file-name)
eh=$("$cc" -print-file-name=libgcc_eh.a)
target=$("$cc" -dumpmachine)
for file in "$runtime" "$eh"; do
    test "$file" -ef "${cc%/bin/gcc}/lib/gcc/$target/14.2.0/${file##*/}"
done
ln -s "$assembler" as
ln -s "$linker" ld
driver=("$cc" -B"$PWD/" -nostdinc -isystem "$("$cc" -print-file-name=include)" -isystem "$root/usr/include")
for tool in as ld; do test "$("${driver[@]}" -print-prog-name="$tool")" -ef "$tool"; done
cat >main.c <<'SRC'
extern int gcc_probe(int, char **);
extern int libc_probe(void);
int main(int argc, char **argv) {
    return gcc_probe(argc, argv) || libc_probe();
}
SRC
"${driver[@]}" -O2 -c main.c
"${driver[@]}" -O2 -Dmain=gcc_probe -c "$gcc_probe" -o compiler.o
"${driver[@]}" -O2 -Dmain=libc_probe -c "$libc_probe" -o threads.o
"$ar" rcs probes.a compiler.o threads.o
common=(-nostdlib -no-pie "$lib/crt1.o" "$lib/crti.o" main.o probes.a)
"${driver[@]}" "${common[@]}" -Wl,-Map,dynamic.map,--dynamic-linker,"$loader" \
    "$root/lib64/libc.so.6" "$lib/libc_nonshared.a" -Wl,--as-needed "$loader" "$runtime" "$lib/crtn.o" -o dynamic
"${driver[@]}" "${common[@]}" -static -Wl,-Map,static.map,--start-group \
    "$lib/libc.a" "$runtime" "$eh" -Wl,--end-group "$lib/crtn.o" -o static
for mode in dynamic static; do
    grep -Fq "$runtime(" "$mode.map"
    "$readelf" -l "$mode" >"$mode.elf"
done
grep -F "Requesting program interpreter: $loader" dynamic.elf
if grep INTERP static.elf; then exit 1; fi
"$loader" --inhibit-cache --library-path "$root/lib64" --list ./dynamic >loaded
grep -F "libc.so.6 => $root/lib64/libc.so.6 " loaded
"$loader" --inhibit-cache --library-path "$root/lib64" ./dynamic >dynamic.log
./static >static.log
printf '14.2.0\n2.39\n' >expected
cmp expected dynamic.log
cmp expected static.log
sha256sum compiler.o threads.o probes.a dynamic static
echo "COMBINED_PASS $target"
