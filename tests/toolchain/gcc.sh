#!/usr/bin/env bash
# Run in a fresh native Linux build directory with a GCC release source tree.
set -euo pipefail
verify=$(realpath "$(dirname "$0")/gcc-products.sh")
bin=$(realpath "${1:?full staged usr/bin}")
src=$(realpath "${2:?GCC 14.2.0 source}")
out=${3:?new output directory}
deps=$(realpath "${4:-/usr}")
gawk=$(realpath "${5:?GNU Awk executable}")
test -x "$gawk"
machine=$(gcc -dumpmachine)
for tool in awk sed grep ar ranlib nm objdump readelf; do test -x "$bin/$tool"; done
mkdir "$out"
cd "$out"
mkdir bootstrap obj tmp
ln -s "$gawk" bootstrap/gawk
ln -s "$gawk" bootstrap/awk
for tool in bash sh make gcc cc g++ as ld; do
    path=/usr/bin/$tool
    if [[ $tool == sh ]]; then path=/bin/bash; fi
    test -x "$path"
    ln -s "$path" "bootstrap/$tool"
done
unset MAKEFLAGS MFLAGS CONFIG_SITE AR AS LD NM RANLIB STRIP OBJDUMP OBJCOPY SED READELF
unset CC CXX BUILD_CC CPPFLAGS CXXFLAGS LDFLAGS PYTHON GREP EGREP FGREP AWK
export TMPDIR=$PWD/tmp PATH="$PWD/bootstrap:$bin" LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
export CFLAGS="-O0 -g0 -pipe" CXXFLAGS="-O0 -g0 -pipe"
# Recursive GCC rules replace CPPFLAGS when building host generators.
export CPATH="$deps/include:$deps/include/$machine" LIBRARY_PATH="$deps/lib/$machine"
export CPPFLAGS="-I$deps/include -I$deps/include/$machine" LDFLAGS="-L$deps/lib/$machine"
cd obj
/bin/bash "$src/configure" --disable-bootstrap --enable-languages=c --disable-multilib \
    --disable-nls --disable-werror --enable-checking=release --without-isl --disable-lto \
    --disable-libsanitizer --disable-libquadmath --disable-libgomp --disable-libssp \
    --disable-libatomic --disable-libitm --disable-libstdcxx --without-zstd \
    >../configure.log 2>&1 || { /usr/bin/tail -30 ../configure.log >&2; exit 1; }
make -j"${JOBS:-3}" all-gcc all-target-libgcc >../build.log 2>&1 || {
    /usr/bin/tail -30 ../build.log >&2; exit 1;
}
bash "$verify" ..
