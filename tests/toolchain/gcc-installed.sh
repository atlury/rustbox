#!/usr/bin/env bash
# Stage GCC and libgcc, optionally including the C++ frontend and runtime.
set -euo pipefail
bin=$(realpath "${1:?staged Rustbox usr/bin}")
work=$(realpath "${2:?completed GCC build}")
dest=$(realpath -m "${3:?new install root}")
mkdir "$dest"
cd "$work"
export RUSTBOX_GCC_BIN=$bin
if [[ -f bootstrap/opt-gather.awk ]]; then export RUSTBOX_GATHER=$work/bootstrap/opt-gather.awk; fi
export TMPDIR="$work/tmp" PATH="$work/bootstrap:$bin" LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
unset MAKEFLAGS MFLAGS
target=$(obj/gcc/xgcc -B"$work/obj/gcc/" -dumpmachine)
# Use the release manual, even if a generated prerequisite is newer.
src=$(sed -n 's/^srcdir = //p' obj/gcc/Makefile)
mkdir -p obj/gcc/doc
cp "$src/doc/gcc.1" obj/gcc/doc/gcc.1
targets=(install-gcc install-target-libgcc)
if [[ ${WITH_CXX:-0} == 1 ]]; then
    cp "$src/doc/g++.1" obj/gcc/doc/g++.1
    targets+=(install-target-libstdc++-v3)
fi
make -C obj -j"${JOBS:-3}" DESTDIR="$dest" "${targets[@]}" >install.log 2>&1 || {
    /usr/bin/tail -25 install.log >&2; exit 1;
}
prefix=$dest/usr/local
if grep -E 'Error [0-9]+ \(ignored\)|command not found' install.log >&2; then exit 1; fi
cmp "$src/doc/gcc.1" "$prefix/share/man/man1/gcc.1"
gcc=$prefix/bin/gcc
test -x "$gcc"
test "$("$gcc" -dumpmachine)" = "$target"
test "$("$gcc" -dumpfullversion -dumpversion)" = 14.2.0
cc1=$("$gcc" -print-prog-name=cc1)
runtime=$("$gcc" -print-libgcc-file-name)
test "$cc1" -ef "$prefix/libexec/gcc/$target/14.2.0/cc1"
test "$runtime" -ef "$prefix/lib/gcc/$target/14.2.0/libgcc.a"
"$gcc" -O2 -static-libgcc -Wl,-Map,installed.map probe.c -o installed
grep -Fq "$runtime(" installed.map
./installed >installed.log
cmp version installed.log
printf 'installed compiler and runtime passed for %s\n' "$target"
