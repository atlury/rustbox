#!/bin/bash
# Assemble an isolated development root from trusted local release products.
set -euo pipefail
source "$(dirname "$0")/../rootfs/merge-bin.sh"
export COPYFILE_DISABLE=1
arch=${1:?architecture}
release=$(cd "${2:?verified release}" && pwd)
seed=$(cd "${3:?external tools tree}" && pwd)
math=$(cd "${4:?math library tree or seed}" && pwd)
out=${5:?new staging directory}
shift 5
case $arch in aarch64|x86_64) ;; *) exit 2;; esac
elf=
compiler=
if (( $# )) && [[ $1 != --gcc ]]; then
    if [[ -n $1 ]]; then
        [[ $arch == x86_64 ]]
        elf=$(cd "$1" && pwd)
    fi
    shift
fi
if (( $# )); then
    [[ $# == 2 && $1 == --gcc ]]
    compiler=$(cd "$2" && pwd)
fi
mkdir "$out"
cd "$out"
mkdir root gcc-tools
tar xf "$release/rustbox-rootfs-$arch.tar.gz" -C root
tools=$release/gcc-14.2.0-binutils-2.42-$arch.tar.gz
tar xf "$tools" -C gcc-tools target gcc-probe.c glibc-probe.c
# Extract directly so GCC's aliases and the target binutils share their inodes.
if [[ -n $compiler ]]; then
    tar xf "$tools" -C root --strip-components 1 binutils/usr/local
    tar xf "$compiler/gcc-out.tar.gz" -C root usr/local
    cp "$compiler/gcc.sha256" gcc-tools/
else
    tar xf "$tools" -C root --strip-components 1 gcc/usr/local binutils/usr/local
    # The original compiler ran fixincludes on the bootstrap host's libc.
    # On ARM64 its condition initializer conflicts with the glibc 2.39 headers.
    rm -f "root/usr/local/lib/gcc/$(cat gcc-tools/target)/14.2.0/include-fixed/pthread.h"
fi
# UAPI includes distinct xt_MARK.h and xt_mark.h. Never unpack these on a
# case-insensitive staging volume. Consume the same members for tar and newc.
cp "$release/linux-6.12.0-uapi-$arch.tar.gz" uapi.tar.gz
cp "$release/$arch/uapi.sha256" gcc-tools/
# The header tar contains files only. The kernel needs explicit newc parents.
bsdtar -tf uapi.tar.gz | while IFS= read -r file; do
    dir=root/${file%/*}
    [[ -d $dir ]] || mkdir -p "$dir"
done
mkdir -p root/{lib,lib64,root,proc,sys,tmp,run,var/tmp,etc,usr/local}
chmod 1777 root/{tmp,var/tmp}
parts=(usr/include usr/lib64 lib64 usr/bin/ld.so)
# Older Rustbox releases need the glibc provider. Preserve native links.
if [[ ! -L root/sbin/ldconfig ]]; then parts+=(sbin/ldconfig); fi
if [[ $arch == aarch64 ]]; then parts+=(lib/ld-linux-aarch64.so.1); fi
tar xf "$release/glibc-2.39-$arch-sysroot.tar.gz" -C root "${parts[@]}"
if [[ -n $elf ]]; then
    cp "$elf"/include/{libelf.h,gelf.h} root/usr/include/
    cp "$elf/lib/libelf.so.1" root/lib64/
    ln -s ../../lib64/libelf.so.1 root/usr/lib64/libelf.so
fi
cp "$seed"/usr/bin/{bash,make} root/usr/bin/
cp "$seed/lib/$arch-linux-gnu/libtinfo.so.6" root/lib64/
# The rebuilt libraries use the upstream libtool install path in DT_RPATH.
mkdir -p root/opt/math/lib
for lib in libgmp.so.10 libmpfr.so.6 libmpc.so.3; do
    src=$math/lib/$arch-linux-gnu/$lib
    if [[ $math == "$seed" ]]; then
        cp "$src" root/lib64/
    else
        cp "$src" root/opt/math/lib/
        ln -s "../opt/math/lib/$lib" "root/lib64/$lib"
    fi
done
cd root
rustbox_merge_bin .
[[ -L usr/bin/ldconfig ]] || ln -s ../../sbin/ldconfig usr/bin/ldconfig
[[ -L usr/bin/addr2line ]] || ln -s ../local/bin/addr2line usr/bin/addr2line
test -x usr/bin/ldconfig
test -x usr/bin/addr2line
ln -s lib64 usr/lib
ln -s bash usr/bin/sh
for name in gcc cpp as ld; do ln -s "../local/bin/$name" "usr/bin/$name"; done
if [[ -n $compiler ]]; then
    for name in g++ c++; do ln -s "../local/bin/$name" "usr/bin/$name"; done
    ln -s ../usr/local/lib64/libstdc++.so.6 lib64/libstdc++.so.6
    test -x usr/bin/g++
    test -s lib64/libstdc++.so.6
fi
ln -s gcc usr/bin/cc
ln -s ../usr/local/lib64/libgcc_s.so.1 lib64/libgcc_s.so.1
test -x usr/bin/ld.so
test -x usr/bin/gcc
test -s usr/include/stdio.h
test -L usr/bin/ldd
cd ..
bsdtar --uid 0 --gid 0 -czf developer.tar.gz -C root . "@$PWD/uapi.tar.gz"
