#!/bin/bash
# Use only inside a fresh development root. In archive mode no disk is attached.
set -euo pipefail
case ${1:-} in
    --archive) [[ ! -e /opt/math && ! -L /opt/math ]] ;;
    "") [[ $(</sys/block/vda/serial) == RBMATH && $(</sys/block/vda/size) == 32768 ]] ;;
    *) exit 2 ;;
esac
export PATH=/usr/bin:/sbin LC_ALL=C SHELL=/bin/bash
if [[ ${1:-} == --archive && -f /etc/ld.so.conf ]]; then
    # Libtool invokes literal awk for Debian's loader includes, ignoring AWK.
    mkdir tools
    cp gcc-awk.sh tools/awk
    chmod +x tools/awk
    export PATH="$PWD/tools:$PATH" RUSTBOX_GCC_BIN=/usr/bin
fi
export CONFIG_SHELL=/bin/bash CC=gcc CFLAGS="-O1 -g0" M4=/usr/bin/m4
prefix=/opt/math
for src in gmp-6.3.0 mpfr-4.1.0 mpc-1.2.1;do
    echo "MATH_START $src"
    tar xf "$src".tar.*
    args=()
    case $src in
        gmp-*) args=(--disable-cxx);;
        mpfr-*) args=(--with-gmp="$prefix");;
        mpc-*) args=(--with-gmp="$prefix" --with-mpfr="$prefix");;
    esac
    mkdir "$src-build"
    cd "$src-build"
    run() {
        local log=$1
        shift
        if ! "$@" >"$log" 2>&1; then
            tail -30 "$log"
            if [[ $log == configure.log ]];then grep -E 'error:|cannot find|not found' config.log | tail -12; fi
            exit 1
        fi
        if grep -E '(g?awk|rustbox-awk): |command not found|Error [0-9]+ \(ignored\)|Linux errno|unsupported option' "$log"; then exit 1;fi
    }
    run configure.log bash "../$src/configure" --build="$(gcc -dumpmachine)" --prefix="$prefix" \
        --disable-static --enable-shared "${args[@]}"
    if [[ $src == gmp-* ]];then
        grep -F "checking format of \`double' floating point... IEEE little endian" configure.log
    fi
    echo "MATH_CONFIGURED $src"
    run all.log make -j6 all
    run install.log make -j6 install
    echo "MATH_INSTALLED $src"
    cd ..
    export LD_LIBRARY_PATH=$prefix/lib
done
cat >numbers.c <<'SRC'
#include <mpc.h>
#include <string.h>
int main(void) {
    if (strcmp(gmp_version, "6.3.0") || strcmp(mpfr_get_version(), "4.1.0") ||
        strcmp(mpc_get_version(), "1.2.1")) return 1;
    mpc_t z;
    mpc_init2(z, 256);
    mpc_set_ui_ui(z, 3, 4, MPC_RNDNN);
    mpc_sqr(z, z, MPC_RNDNN);
    int failed = mpfr_cmp_si(mpc_realref(z), -7) || mpfr_cmp_ui(mpc_imagref(z), 24);
    mpc_clear(z);
    return failed;
}
SRC
gcc -O2 -I"$prefix/include" numbers.c -L"$prefix/lib" -lmpc -lmpfr -lgmp -o numbers
ld.so --list ./numbers >libraries
cat libraries
./numbers
out=export/lib/$(uname -m)-linux-gnu
mkdir -p "$out"
for lib in libgmp.so.10 libmpfr.so.6 libmpc.so.3; do
    grep -Fq "$lib => $prefix/lib/$lib " libraries
    /usr/local/bin/strip --strip-unneeded -o "$out/$lib" "$prefix/lib/$lib"
done
LD_LIBRARY_PATH=$out ./numbers
tar czf math.tar.gz -C export lib
size=$(stat -c %s math.tar.gz)
((size > 0 && size < 16777216))
sha256sum math.tar.gz
if [[ ${1:-} != --archive ]]; then
    cat math.tar.gz >/dev/vda
    sync
fi
echo "MATH_PASS $size"
