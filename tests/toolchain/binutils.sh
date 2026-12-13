#!/usr/bin/env bash
# Run on a native Linux target with a clean binutils 2.42 source tree.
set -euo pipefail
bin=$(realpath "${1:?staged usr/bin}")
src=$(realpath "${2:?binutils source}")
out=${3:?new build directory}
awk_wrapper=$(realpath "$(dirname "$0")/gcc-awk.sh")
newgcc=
tools=(bash sh make gcc cc g++ as ld)
if [[ ${4:-} == --developer ]]; then
    [[ $bin == /usr/bin && ! -e /usr/bin/g++ && ! -e /usr/bin/perl && ! -e /usr/bin/python3 ]]
    tools=()
    export CC=gcc CC_FOR_BUILD=gcc CXX=no MAKEINFO=false
elif [[ -n ${4:-} ]]; then
    tree=$(realpath "$4")/obj
    triple=$("$tree/gcc/xgcc" -B"$tree/gcc/" -dumpmachine)
    test -s "$tree/$triple/libgcc/libgcc.a"
    newgcc=1
fi
mkdir "$out"
cd "$out"
mkdir bootstrap obj tmp
for tool in "${tools[@]}"; do
    if [[ -n $newgcc && ($tool == gcc || $tool == cc) ]]; then
        printf '#!/bin/bash\nexec %q -B%q -B%q "$@"\n' "$tree/gcc/xgcc" "$tree/$triple/libgcc/" "$tree/gcc/" >"bootstrap/$tool"
        chmod +x "bootstrap/$tool"
        continue
    fi
    path=/usr/bin/$tool
    if [[ $tool == sh ]]; then path=/bin/bash; fi
    test -x "$path"
    ln -s "$path" "bootstrap/$tool"
done
overrides="MANS="
if [[ ${WITH_INFO:-0} == 1 ]]; then
    test -x /usr/bin/makeinfo
    ln -s /usr/bin/makeinfo bootstrap/
else
    # Automake's documentation targets are separate from the requested binaries.
    overrides+=" INFO_DEPS="
fi
unset MAKEFLAGS MFLAGS CONFIG_SITE AR AS LD NM RANLIB STRIP OBJDUMP OBJCOPY SED AWK
export RUSTBOX_GCC_BIN=$bin
mkdir awk-tools
if [[ ${4:-} != --developer ]]; then
    for name in awk gawk; do ln -s "$awk_wrapper" "awk-tools/$name"; done
fi
export TMPDIR=$PWD/tmp PATH="$PWD/awk-tools:$bin:$PWD/bootstrap" LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
if [[ ${4:-} == --developer ]]; then export PATH=$bin;fi
export CFLAGS=-Os CXXFLAGS=-Os
if [[ -n $newgcc ]]; then
    export CC=gcc CC_FOR_BUILD=gcc
    test "$(gcc -dumpfullversion -dumpversion)" = 14.2.0
    gcc -print-prog-name=cc1 | grep -F "$tree/gcc/"
fi
cd obj
/bin/bash "$src/configure" --disable-werror --disable-nls --disable-gprofng --disable-gdb \
    --disable-sim --disable-gprof --disable-gold --disable-libctf --disable-debug \
    --without-zstd --without-debuginfod >../configure.log 2>&1 || { tail -35 ../configure.log; exit 1; }
make -j"${JOBS:-6}" "MAKEOVERRIDES=$overrides" all-binutils all-gas all-ld >../build.log 2>&1 || {
    /usr/bin/grep -Ei 'Error [1-9]|error:|denied|not found|unsupported|no such file|no space left|cannot' ../build.log | /usr/bin/tail -30 >&2 || :
    /usr/bin/tail -20 ../build.log >&2
    exit 1
}
if grep -E '(g?awk|rustbox-awk): |command not found|Error [0-9]+ \(ignored\)' ../{build,configure}.log; then exit 1; fi
for part in binutils bfd gas ld opcodes; do
    test -s "$part/po/Makefile"
    grep -Eq '^(SRC-)?POTFILES =' "$part/po/Makefile"
done
for tool in gas/as-new ld/ld-new binutils/{ar,nm-new,objdump,objcopy,strip-new,readelf}; do
    "$tool" --version >version.txt
    head -1 version.txt
done
printf '.text\n.global start\nstart:\n nop\n' >check.s
gas/as-new -o check.o check.s
binutils/ar rcs check.a check.o
ld/ld-new -e start -o check check.a
binutils/readelf -h check | grep 'Machine:'
binutils/nm-new check | grep ' T start$'
ld/ld-new -e start --defsym test=start+16 -o check2 check.a
start=$(binutils/nm-new check2 | awk '$3=="start" {print $1}')
test=$(binutils/nm-new check2 | awk '$3=="test" {print $1}')
[[ -n $start && -n $test && $((16#$test - 16#$start)) == 16 ]]
echo "verified --defsym test=start+16"
