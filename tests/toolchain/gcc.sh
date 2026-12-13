#!/usr/bin/env bash
# Run in a fresh native Linux build directory with a GCC release source tree.
set -euo pipefail
verify=$(realpath "$(dirname "$0")/gcc-products.sh")
bin=$(realpath "${1:?full staged usr/bin}")
src=$(realpath "${2:?GCC 14.2.0 source}")
out=${3:?new output directory}
deps=$(realpath "${4:-/usr}")
if [[ ${5:-} == --rustbox ]]; then
    gawk=${verify%/*}/gcc-awk.sh
    export RUSTBOX_GCC_BIN=$bin
else
    gawk=$(realpath "${5:?GNU Awk executable or --rustbox}")
fi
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
if [[ ${5:-} == --rustbox ]]; then
    gather=$src/gcc/opt-gather.awk
    test "$(sha256sum <"$gather" | cut -d ' ' -f1)" = 2306c1df09e984c35cec3918c7d58df9949d7ea7a80d3e7332d732129882c7a1
    export RUSTBOX_GATHER=$PWD/bootstrap/opt-gather.awk
    sed '/sort(record,numrec)/d; s/print record\[i\]/print record[i] | "sort"/' "$gather" >"$RUSTBOX_GATHER"
fi
cd obj
languages=(--enable-languages=c --disable-libstdcxx)
targets=(all-gcc all-target-libgcc)
bootstrap=(--disable-bootstrap)
if [[ ${WITH_CXX:-0} == 1 ]]; then
    languages=(--enable-languages=c,c++ --disable-libstdcxx-pch)
    targets+=(all-target-libstdc++-v3)
fi
if [[ ${GCC_BOOTSTRAP:-0} == 1 ]]; then
    [[ ${WITH_CXX:-0} == 1 ]]
    bootstrap=(--enable-bootstrap --without-build-config)
    flags='-Os -g0 -pipe'
    targets=(bootstrap "STAGE1_CFLAGS=$CFLAGS" "BOOT_CFLAGS=$flags" "CFLAGS_FOR_TARGET=$flags" "CXXFLAGS_FOR_TARGET=$flags")
fi
/bin/bash "$src/configure" "${bootstrap[@]}" "${languages[@]}" --disable-multilib \
    --disable-nls --disable-werror --enable-checking=release --without-isl --disable-lto \
    --disable-libsanitizer --disable-libquadmath --disable-libgomp --disable-libssp \
    --disable-libatomic --disable-libitm --without-zstd \
    >../configure.log 2>&1 || { /usr/bin/tail -30 ../configure.log >&2; exit 1; }
make -j"${JOBS:-3}" "${targets[@]}" >../build.log 2>&1 || {
    grep -Ei 'error:|Error [1-9]|not found|Linux errno|unsupported option' ../build.log | tail -12 >&2 || :
    /usr/bin/tail -30 ../build.log >&2; exit 1;
}
if [[ ${GCC_BOOTSTRAP:-0} == 1 ]]; then
    [[ $(<stage_current) == stage3 && $(<stage_last) == stage3 && $(<stage_final) == stage3 ]]
    test -f compare
    grep -Fx 'Comparing stages 2 and 3' ../build.log
    grep -Fx 'Comparison successful.' ../build.log
    # Upstream skips missing pairs. Compare the compiler object sets as well.
    for tree in prev-gcc gcc; do
        (cd "$tree" && find . -type f -name '*.o' ! -name 'cc*-checksum.o' -print0 |
            xargs -0 sha256sum | sort) >"../$tree.objects"
    done
    cmp ../prev-gcc.objects ../gcc.objects || {
        comm -3 ../prev-gcc.objects ../gcc.objects | head -20
        exit 1
    }
    count=$(wc -l <../gcc.objects)
    ((count >= 500))
    echo "GCC_BOOTSTRAP_PASS $count"
fi
if [[ ${5:-} == --rustbox ]]; then
    test -s gcc/Make-hooks && test -s gcc/option-includes.mk || exit 1
    cat gcc/Make-hooks gcc/option-includes.mk | sort -u >../insertions
    sort -u gcc/Makefile >../expanded
    comm -23 ../insertions ../expanded >../omitted
    if test -s ../omitted; then head ../omitted; exit 1; fi
    grep -qx 'libbacktrace_cv_sys_filetype=elf64' libbacktrace/config.log
    if grep -E '(g?awk|rustbox-awk): |command not found|could not determine output file type' ../{build,configure}.log; then exit 1; fi
fi
bash "$verify" ..
