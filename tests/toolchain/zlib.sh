#!/bin/bash
# Exercise a relocated bundle on real binutils 2.42 sources, with GNU Make.
set -euo pipefail
stage=$(realpath "${1:?Rustbox bin}")
bundle=$(realpath "${2:?extracted local compiler bundle}")
root=$(realpath "${3:?glibc sysroot}")
src=$(realpath "${4:?binutils sources}")/zlib
uapi=$(realpath "${6:?Linux headers root}")/usr/include
test -s "$uapi/linux/limits.h"
mkdir "${5:?new work directory}"
cd "$5"
mkdir test
unset MAKEFLAGS MFLAGS GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH LD_LIBRARY_PATH LD_PRELOAD
export PATH=$stage LC_ALL=C TMPDIR=$PWD
CC=$bundle/gcc/usr/local/bin/gcc
tools=$bundle/binutils/usr/local/bin
test "$("$CC" -dumpmachine)" = "$(cat "$bundle/target")"
runtime=$("$CC" -print-libgcc-file-name)
eh=$("$CC" -print-file-name=libgcc_eh.a)
lib=$root/usr/lib64
inc=$("$CC" -print-file-name=include)
for tool in as ld; do test "$("$CC" -B"$tools/" -print-prog-name="$tool")" -ef "$tools/$tool"; done
export src CC tools runtime eh lib inc root uapi
/usr/bin/make -rR -j"${JOBS:-4}" SHELL=/bin/bash -f - <<'MAKE'
objects = adler32.o compress.o crc32.o deflate.o gzread.o gzclose.o gzwrite.o gzlib.o \
          infback.o inffast.o inflate.o inftrees.o trees.o uncompr.o zutil.o
driver = $(CC) -B$(tools)/ --sysroot=$(root)
all: example minigzip
$(objects) test/example.o test/minigzip.o: %.o: $(src)/%.c
	$(driver) -O2 -DHAVE_UNISTD_H -nostdinc -I$(src) -isystem $(inc) -isystem $(root)/usr/include -isystem $(uapi) -c $< -o $@
libz.a: $(objects)
	$(tools)/ar rc $@ $^
	$(tools)/ranlib $@
example minigzip: %: test/%.o libz.a
	$(driver) -nostdlib -static -no-pie $(lib)/crt1.o $(lib)/crti.o $^ \
	    -Wl,-Map,$@.map,--start-group $(lib)/libc.a $(runtime) $(eh) -Wl,--end-group $(lib)/crtn.o -o $@
MAKE
for f in example minigzip; do
    grep -Fq "$lib/libc.a(" "$f.map"
    grep -Fq "libz.a(" "$f.map"
    "$tools/readelf" -l "$f" >"$f.elf"
    if grep INTERP "$f.elf"; then exit 1; fi
    "$tools/strip" "$f"
done
./example
./minigzip <libz.a >data.gz
gzip -dc data.gz >data
cmp libz.a data
gzip -c libz.a >reference.gz
./minigzip -d <reference.gz >data
cmp libz.a data
echo "ZLIB_CONSUMER_PASS $(cat "$bundle/target")"
