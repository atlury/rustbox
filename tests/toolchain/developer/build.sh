#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/sbin HOME=/root SHELL=/bin/bash LC_ALL=C
[[ " $(</proc/cmdline) " == *" rustbox.developer=1 "* ]] || exit 1
exec </dev/console >/dev/console 2>&1
trap 'rust-init poweroff' EXIT
trap 'echo "DEVELOPER_FAIL line $LINENO"' ERR
test "$(</proc/1/comm)" = init || test "$(</proc/1/comm)" = rust-init
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH LD_LIBRARY_PATH LD_PRELOAD
export LD_BIND_NOW=1
cd /work
echo DEVELOPER_READY
(cd / && sha256sum -c --quiet /work/uapi.sha256)
echo "UAPI_PASS $(wc -l <uapi.sha256)"
target=$(gcc -dumpmachine)
test "$target" = "$(cat target)"
test "$(gcc -dumpfullversion)" = 14.2.0
gcc -print-search-dirs
for obj in crt1.o crti.o crtn.o; do test "$(gcc -print-file-name="$obj")" -ef "/usr/lib64/$obj"; done
for tool in as ld; do
    "$tool" --version >version
    head -1 version
    grep -q '2\.42' version
done
if [[ -f binutils.sha256 ]]; then
    (cd /usr/local/bin && sha256sum -c /work/binutils.sha256)
    for tool in as ld; do
        test "$(gcc -print-prog-name="$tool")" -ef "/usr/bin/$tool"
    done
    echo BINUTILS_REPLAY_PASS
fi
tools=(/usr/bin/{make,bash,gcc,as,ld} "$(gcc -print-prog-name=cc1)")
if [[ -f gcc.sha256 ]]; then
    test ! -e /opt/cxx
    test -s gcc.sha256
    (cd / && sha256sum -c --quiet /work/gcc.sha256)
    sha256sum gcc.sha256
    for driver in gcc g++; do
        test "/usr/bin/$driver" -ef "/usr/local/bin/$driver"
        test "$("$driver" -dumpmachine)" = "$target"
    done
    cc1plus=$(g++ -print-prog-name=cc1plus)
    test "$cc1plus" -ef "/usr/local/libexec/gcc/$target/14.2.0/cc1plus"
    tools+=(/usr/bin/g++ "$cc1plus")
    g++ -O2 -pthread probe.cc -o cxx-probe
    ld.so --list ./cxx-probe >deps
    grep -F 'libstdc++.so.6 => /lib64/libstdc++.so.6 ' deps
    test "$(./cxx-probe)" = 3
    echo GCC_REPLAY_PASS
fi
for tool in "${tools[@]}"; do
    ld.so --list "$tool" >deps
    echo "LOADER $tool"
    cat deps
    ldd "$(realpath "$tool")" >listed
    for file in listed deps; do
        awk '$1 ~ /^lib/ && $2 == "=>" {print $1, $3}' "$file" >"$file.names"
    done
    test -s deps.names
    cmp listed.names deps.names
    grep -q 'libc.so.6 => /lib64/libc.so.6 ' deps
    if [[ $tool == */cc1 || $tool == */cc1plus ]]; then
        for lib in libgmp.so.10 libmpfr.so.6 libmpc.so.3; do grep -Fq "$lib => /lib64/$lib " deps;done
    fi
done
cat >Makefile <<'MAKE'
all: gcc-probe glibc-probe static
static: glibc-probe.c
	$(CC) -static -pthread $< -o $@
MAKE
make -j3 CC=gcc CFLAGS="-O2 -pthread"
test "$(./gcc-probe)" = 14.2.0
test "$(./glibc-probe)" = 2.39
test "$(./static)" = 2.39
cat >condition.c <<'SRC'
#include <pthread.h>
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
int main(void) { return pthread_cond_destroy(&cond); }
SRC
gcc -Werror -pthread condition.c -o condition
./condition
echo PTHREAD_INIT_PASS
ldd ./glibc-probe
if ldd ./static >static.log 2>&1;then exit 1;fi
grep -F 'not a native dynamic executable' static.log
if [[ -f /usr/include/gelf.h ]]; then
    cat >read-object.c <<'SRC'
#include <fcntl.h>
#include <gelf.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    if (elf_version(EV_CURRENT) == EV_NONE) return 1;
    int fd = open("input.o", O_RDONLY);
    if (fd < 0) return 2;
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    GElf_Ehdr h;
    size_t strings;
    if (!elf || !gelf_getehdr(elf, &h) || h.e_machine != EM_X86_64 ||
        h.e_type != ET_REL || elf_getshdrstrndx(elf, &strings)) return 3;
    int code = 0, symbols = 0;
    for (Elf_Scn *s = NULL; (s = elf_nextscn(elf, s));) {
        GElf_Shdr sh;
        if (!gelf_getshdr(s, &sh)) return 4;
        const char *name = elf_strptr(elf, strings, sh.sh_name);
        if (!name) return 5;
        if (!strcmp(name, ".text") && sh.sh_size && (sh.sh_flags & SHF_EXECINSTR)) code++;
        if (sh.sh_type == SHT_SYMTAB && sh.sh_size) symbols++;
    }
    return elf_end(elf) || close(fd) || code != 1 || symbols != 1;
}
SRC
    gcc -c gcc-probe.c -o input.o
    gcc -Wall -Werror read-object.c -lelf -o read-object
    ./read-object
    ld.so --list ./read-object >deps
    grep -F 'libelf.so.1 => /lib64/libelf.so.1 ' deps
    echo OBJTOOL_LIBELF_PASS
fi
echo "DEVELOPER_PASS $target"
if [[ -f math.sh ]]; then bash math.sh; fi
if [[ -f kernel.sh ]]; then bash kernel.sh; fi
if [[ -f binutils-build.sh ]]; then bash binutils-build.sh; fi
if [[ -f python-build.sh ]]; then bash python-build.sh; fi
if [[ -f glibc-build.sh ]]; then bash glibc-build.sh; fi
if [[ -f gcc-build.sh ]]; then bash gcc-build.sh; fi
