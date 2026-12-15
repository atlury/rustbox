#!/usr/bin/env bash
# Native glibc 2.39 build in a new directory, using the full staged install.
set -euo pipefail
check=$(realpath "$(dirname "$0")/glibc-products.sh")
bin=$(realpath "${1:?staged usr/bin}")
src=$(realpath "${2:?glibc 2.39 source}")
out=${3:?new build directory}
configure=$src/configure
mode=${4:-}
tools=(bash sh make python3 gcc cc g++ as ld)
export GNU_BINUTILS=/usr/bin
if [[ $mode == --developer ]]; then
    [[ $bin == /usr/bin && ! -e /usr/bin/python3 ]]
    if [[ -e /usr/bin/g++ ]]; then
        # build.sh checked both drivers against the guest compiler manifest.
        [[ -s gcc.sha256 && /usr/bin/g++ -ef /usr/local/bin/g++ ]]
    fi
    tools=()
    export GNU_BINUTILS=/usr/local/bin
    mode=--rustbox
fi
if [[ $mode == --rustbox ]]; then
    test -x "$bin/awk"
    gawk=${check%/*}/glibc-awk.sh
else
    gawk=$(realpath "${4:-/usr/bin/gawk}")
fi
test -x "$gawk"
for tool in ar bison grep objcopy objdump readelf rm sed; do test -x "$bin/$tool"; done
mkdir "$out"
cd "$out"
mkdir bootstrap obj tmp
if [[ ${4:-} == --developer ]]; then
    ln -s "$PWD/../python3" bootstrap/python3
fi
for tool in "${tools[@]}"; do
    path=/usr/bin/$tool
    if [[ $tool == sh ]]; then path=/bin/bash; fi
    test -x "$path"
    ln -s "$path" "bootstrap/$tool"
done
unset MAKEFLAGS MFLAGS CONFIG_SITE AR AS LD NM RANLIB STRIP OBJDUMP OBJCOPY SED READELF
unset CC CXX BUILD_CC CPPFLAGS CXXFLAGS LDFLAGS PYTHON GREP EGREP FGREP BISONFLAGS
export TMPDIR=$PWD/tmp PATH="$bin:$PWD/bootstrap" LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
# The unmodified configure expects GNU banners. Both modes use Rustbox for plural.y.
export AWK=$gawk BISON=/usr/bin/bison OBJDUMP=objdump OBJCOPY=objcopy READELF=readelf
config_args=()
if [[ $mode == --rustbox ]]; then
    export BISON="$bin/bison" RUSTBOX_GLIBC_OBJ="$PWD/obj" RUSTBOX_GLIBC_BIN="$bin"
    configure=$PWD/configure
    python3 "${check%/*}/glibc-configure.py" "$src/configure" "$configure"
    config_args=(--srcdir="$src")
fi
# Keep libc's own fortification choice on compilers that inject a distro default.
export CFLAGS="-O2 -U_FORTIFY_SOURCE -pipe"
cd obj
if [[ ${4:-} == --developer && $(uname -m) == x86_64 ]]; then
    # libc_sigaction supplies read-only unwind data alongside compiler-generated CFI.
    gcc $CFLAGS -fPIC -fasynchronous-unwind-tables -x c -c -o unwind.o - <<'C'
asm (".section .eh_frame,\"a\",@progbits\n.previous\n");
extern void cb(void);
void handler(void) { cb(); cb(); }
C
    "$GNU_BINUTILS/readelf" -SW unwind.o | grep -E '\.eh_frame +PROGBITS .* A +0 +0 +8$'
    echo X86_UNWIND_PASS
fi
/bin/bash "$configure" "${config_args[@]}" --prefix=/usr --disable-werror --without-selinux >../configure.log 2>&1 || {
    tail -25 ../configure.log >&2
    exit 1
}
if [[ $mode == --rustbox ]]; then
    grep -Fx "AWK = $AWK" config.make
    grep -Fx "BISON = $BISON" config.make
fi
if [[ ${5:-} == --signal ]]; then
    obj=$PWD/signal/libc_sigaction.os
    # csu generates ucontext_i.h for the x86_64 signal trampoline.
    make -s -j4 BISON=bison csu/subdir_lib
    make -s -j4 BISON=bison signal/subdir_lib
    "$GNU_BINUTILS/readelf" -SW "$obj" | grep -E '\.eh_frame +PROGBITS .* A +0 +0 +8$'
    "$GNU_BINUTILS/nm" "$obj" | grep -E ' T __libc_sigaction$'
    gcc -O2 -static ../../glibc-signal.c "$obj" -o signal-test
    ./signal-test
    sha256sum "$obj"
    echo "SIGNAL_PASS $(uname -m)"
    exit 0
fi
make -s -j"${JOBS:-4}" BISON=bison >../build.log 2>&1 || {
    tail -25 ../build.log >&2
    exit 1
}
bash "$check" .. >../products.log 2>&1 || { cat ../products.log >&2; exit 1; }
cat ../products.log
mkdir ../sysroot
make -s -j"${JOBS:-4}" LINGUAS= BISON=bison DESTDIR="$PWD/../sysroot" install >../install.log 2>&1 || {
    tail -25 ../install.log >&2
    exit 1
}
bash "${check%/*}/glibc-installed.sh" .. >../installed.log 2>&1 || { cat ../installed.log >&2; exit 1; }
cat ../installed.log
