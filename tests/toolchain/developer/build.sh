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
for tool in /usr/bin/{make,bash,gcc,as,ld} "$(gcc -print-prog-name=cc1)";do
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
    if [[ $tool == */cc1 ]]; then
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
ldd ./glibc-probe
if ldd ./static >static.log 2>&1;then exit 1;fi
grep -F 'not a native dynamic executable' static.log
echo "DEVELOPER_PASS $target"
if [[ -f math.sh ]]; then bash math.sh; fi
if [[ -f kernel.sh ]]; then bash kernel.sh; fi
