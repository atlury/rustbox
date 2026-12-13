#!/usr/bin/env bash
# Native glibc 2.39 build in a new directory, using the full staged install.
set -euo pipefail
check=$(realpath "$(dirname "$0")/glibc-products.sh")
bin=$(realpath "${1:?staged usr/bin}")
src=$(realpath "${2:?glibc 2.39 source}")
out=${3:?new build directory}
gawk=$(realpath "${4:-/usr/bin/gawk}")
test -x "$gawk"
for tool in ar bison grep objcopy objdump readelf rm sed; do test -x "$bin/$tool"; done
mkdir "$out"
cd "$out"
mkdir bootstrap obj tmp
for tool in bash sh make python3 gcc cc g++ as ld; do
    path=/usr/bin/$tool
    if [[ $tool == sh ]]; then path=/bin/bash; fi
    test -x "$path"
    ln -s "$path" "bootstrap/$tool"
done
unset MAKEFLAGS MFLAGS CONFIG_SITE AR AS LD NM RANLIB STRIP OBJDUMP OBJCOPY SED READELF
unset CC CXX BUILD_CC CPPFLAGS CXXFLAGS LDFLAGS PYTHON GREP EGREP FGREP BISONFLAGS
export TMPDIR=$PWD/tmp PATH="$bin:$PWD/bootstrap" LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
# Configure tests the exact GNU banners. Make runs Rustbox Bison on plural.y.
export AWK=$gawk BISON=/usr/bin/bison OBJDUMP=objdump OBJCOPY=objcopy READELF=readelf
# Keep libc's own fortification choice on compilers that inject a distro default.
export CFLAGS="-O2 -U_FORTIFY_SOURCE -pipe"
cd obj
/bin/bash "$src/configure" --prefix=/usr --disable-werror --without-selinux >../configure.log 2>&1 || {
    tail -25 ../configure.log >&2
    exit 1
}
make -s -j"${JOBS:-4}" BISON=bison >../build.log 2>&1 || {
    tail -25 ../build.log >&2
    exit 1
}
bash "$check" .. >../products.log 2>&1 || { cat ../products.log >&2; exit 1; }
cat ../products.log
# The ELF reader pins all inputs before processing the stubs in each subdirectory.
if [[ $(ulimit -Sn) != unlimited ]] && (( $(ulimit -Sn) < 8192 )); then
    ulimit -Sn 8192
fi
mkdir ../sysroot
make -s -j"${JOBS:-4}" LINGUAS= BISON=bison DESTDIR="$PWD/../sysroot" install >../install.log 2>&1 || {
    tail -25 ../install.log >&2
    exit 1
}
bash "${check%/*}/glibc-installed.sh" .. >../installed.log 2>&1 || { cat ../installed.log >&2; exit 1; }
cat ../installed.log
