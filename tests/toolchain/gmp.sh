#!/bin/bash
# Native static build in a fresh directory, using the local bootstrap archives.
set -euo pipefail
wrapper=$(realpath "$(dirname "$0")/gcc-awk.sh")
stage=$(realpath "${1:?full Rustbox bin}")
bundle=$(realpath "${2:?extracted GCC and binutils}")
root=$(realpath "${3:?glibc sysroot}")
uapi=$(realpath "${4:?exported Linux headers root}")
src=$(realpath "${5:?GMP 6.3.0 source}")
mkdir "${6:?new work directory}"
cd "$6"
mkdir bootstrap tmp
export RUSTBOX_GCC_BIN=$stage
for n in awk gawk; do ln -s "$wrapper" bootstrap/$n;done
gcc=$bundle/gcc/usr/local/bin/gcc
tools=$bundle/binutils/usr/local/bin
for exe in make bash sh; do
    path=/usr/bin/$exe
    if [[ $exe == sh ]]; then path=/bin/bash; fi
    ln -s "$path" "bootstrap/$exe"
done
unset MAKEFLAGS MFLAGS GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH LD_LIBRARY_PATH LD_PRELOAD
unset CC CFLAGS CXX LDFLAGS CPPFLAGS AS LD NM RANLIB AR CONFIG_SITE
export PATH="$PWD/bootstrap:$stage" TMPDIR=$PWD/tmp LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
inc=$("$gcc" -print-file-name=include)
cc=("$gcc" -B"$tools/" -B"$root/usr/lib64/" --sysroot="$root" -nostdinc -isystem "$inc"
    -isystem "$root/usr/include" -isystem "$uapi/usr/include")
driver() {
    {
        printf '#!/bin/bash\nexec '
        printf '%q ' "${cc[@]}" "$@"
        printf '"$@"\n'
    } >bootstrap/gcc
    chmod +x bootstrap/gcc
}
# GMP scans the bytes of the double-format probe with od and Awk.
# Keep configure executables small and bind them to the staged loader.
driver "-Wl,--dynamic-linker,$root/usr/bin/ld.so" "-Wl,-rpath,$root/lib64"
for exe in as ld;do test "$(gcc -print-prog-name="$exe")" -ef "$tools/$exe";done
export M4=$stage/m4 CC=gcc CC_FOR_BUILD=gcc CFLAGS=-O2
export AR=$tools/ar RANLIB=$tools/ranlib NM=$tools/nm LD=$tools/ld AS=$tools/as
bash "$src/configure" --disable-shared --disable-cxx --build="$(gcc -dumpmachine)" >configure.log 2>&1 || {
    tail -30 configure.log >&2;exit 1;
}
grep -Fx "M4 = $M4" mpn/Makefile
grep -Fq "checking format of \`double' floating point... IEEE little endian" configure.log
driver -static
for goal in all check; do
    args=()
    # Automake computes .trs and .log input names in each test directory.
    if [[ $goal == check ]]; then args+=("AWK=$stage/awk --build-root ."); fi
    make -j"${JOBS:-4}" "${args[@]}" "$goal" >"$goal.log" 2>&1 || { tail -24 "$goal.log"; exit 1; }
done
if grep -E '(g?awk|rustbox-awk): |command not found|Error [0-9]+ \(ignored\)|Linux errno|unsupported option' configure.log all.log check.log;then exit 1;fi
test -s .libs/libgmp.a
grep '^SKIP: ' check.log || :
find tests -name '*.trs' -type f -exec cat {} + | sed -n 's/^:test-result: //p' | sort >actual
awk '/^# (PASS|SKIP|XFAIL|FAIL|XPASS|ERROR):/ {sub(/:$/, "", $2); for (i = 0; i < $3; i++) print $2}' check.log | sort >expected
cmp actual expected
test "$(wc -l <actual)" = 178
if grep -vEx 'PASS|SKIP' actual;then exit 1;fi
uniq -c actual
# Preserve directory-qualified identities for an independent Automake comparison.
awk '$1 == ":test-result:" {name = FILENAME; sub(/\.trs$/, "", name); print "GMP_RESULT", name, $2}' tests/*.trs tests/*/*.trs
gcc -O2 -Wl,-Map,probe.map "$bundle/gcc-probe.c" -o probe
grep -Fq "$root/usr/lib64/libc.a(" probe.map
grep -Fq "$(gcc -print-libgcc-file-name)(" probe.map
test "$(./probe)" = 14.2.0
echo "GMP_CONSUMER_PASS $(gcc -dumpmachine)"
