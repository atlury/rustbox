#!/bin/bash
# Build Linux's host libelf dependency using binutils' zlib sources.
set -euo pipefail
export PATH=/usr/bin:/sbin LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
export zlib=$(realpath "${1:?binutils-2.42}/zlib")
elf=$(realpath "${2:?elfutils-0.190}")
mkdir "${3:?new work directory}"
cd "$3"
export CC=gcc CXX=false CFLAGS='-Os -g0' JOBS=${JOBS:-6}
mkdir z obj
# Reuse upstream's list without requiring binutils' toplevel configure.
sed -n '/^ZLIB_SOURCES = /,/^$/p' "$zlib/Makefile.am" >z/sources.mk
make -C z -j"$JOBS" -f - <<'MAKE'
include sources.mk
objects = $(filter %.o,$(ZLIB_SOURCES:.c=.o))
libz.a: $(objects)
	ar rcs $@ $^
%.o: $(zlib)/%.c
	$(CC) $(CFLAGS) -fPIC -DHAVE_UNISTD_H -I$(zlib) -c $< -o $@
MAKE
test "$(ar t z/libz.a | wc -l)" -eq 15
export CPPFLAGS="-I$zlib" LDFLAGS="-L$PWD/z"
cd obj
bash "$elf/configure" --prefix=/usr --disable-dependency-tracking --disable-debuginfod --disable-libdebuginfod \
    --disable-nls --disable-demangler --without-zstd --without-bzlib --without-lzma \
    >configure.log 2>&1 || { tail -26 configure.log;exit 1; }
make -j"$JOBS" -C lib libeu.a >lib.log 2>&1 || { tail -25 lib.log;exit 1; }
make -j"$JOBS" -C libelf libelf.so >elf.log 2>&1 || { tail -26 elf.log;exit 1; }
if grep -E 'command not found|Linux errno|unsupported option|^(g?awk|rustbox-awk): |Error [0-9]+ \(ignored\)' *.log;then exit 1;fi
mkdir -p ../prefix/{include,lib}
cp "$elf"/libelf/{libelf.h,gelf.h,nlist.h} ../prefix/include/
cp libelf/libelf.so ../prefix/lib/libelf.so.1
ln -s libelf.so.1 ../prefix/lib/libelf.so
ldd ../prefix/lib/libelf.so.1
sha256sum ../prefix/lib/libelf.so.1
