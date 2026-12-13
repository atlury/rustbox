#!/bin/bash
# Compare two fresh Linux 6.12 UAPI builds before packaging only exported headers.
set -euo pipefail
bin=$(realpath "${1:?full Rustbox bin}")
kernel=$(realpath "${2:?Linux source}")
arch=$(uname -m)
case $arch in
    aarch64) karch=arm64 ;;
    x86_64) karch=x86 ;;
    *) exit 1 ;;
esac
mkdir "${3:?new work directory}"
cd "$3"
mkdir bootstrap
for tool in bash sh make gcc cc as ld perl python3; do
    test -x "/usr/bin/$tool"
    ln -s "/usr/bin/$tool" bootstrap/
done
export LC_ALL=C
unset MAKEFLAGS MFLAGS ARCH CROSS_COMPILE KBUILD_OUTPUT
for build in candidate reference; do
    mkdir "$build"
    (
        if [[ $build == candidate ]]; then export PATH="$bin:$PWD/bootstrap"; fi
        make -C "$kernel" O="$PWD/$build" ARCH="$karch" -j"${JOBS:-5}" headers
    ) >"$build.log" 2>&1 || { tail -25 "$build.log";exit 1; }
    if grep -E 'command not found|unsupported|denied|error:' "$build.log"; then exit 1; fi
    test -s "$build/usr/include/linux/limits.h"
    (cd "$build";find usr/include -type f -name '*.h' -print0 | sort -z | xargs -0 sha256sum) >"$build.sha256"
done
cmp candidate.sha256 reference.sha256
cp reference.sha256 uapi.sha256
dest=$PWD/linux-6.12.0-uapi-$arch.tar.gz
(cd candidate;find usr/include -type f -name '*.h' -print0 | sort -z |
    tar --null --owner=0 --group=0 --mtime=@0 -czf "$dest" -T -)
wc -l uapi.sha256
