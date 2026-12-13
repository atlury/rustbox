#!/bin/bash
# Local bootstrap products only. Run outside the restricted build PATH.
set -euo pipefail
combined=$(realpath "$(dirname "$0")/combined.sh")
tools=$(realpath "${1:?GCC DESTDIR}")
utils=$(realpath "${2:?binutils DESTDIR}")
compiler=$(realpath "${3:?GCC probe}")
libc=$(realpath "${4:?glibc probe}")
work=${5:?new bundle directory}
mkdir "$work"
cd "$work"
mkdir payload
cp -a "$tools" payload/gcc
cp -a "$utils" payload/binutils
cp "$combined" payload/
cp "$compiler" payload/gcc-probe.c
cp "$libc" payload/glibc-probe.c
cd payload
./gcc/usr/local/bin/gcc -dumpmachine >target
find gcc binutils -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >../manifest
sha256sum combined.sh gcc-probe.c glibc-probe.c target >>../manifest
mv ../manifest SHA256SUMS
sha256sum --check --quiet SHA256SUMS
tar czf ../tools.tar.gz gcc binutils combined.sh gcc-probe.c glibc-probe.c target SHA256SUMS
cd ..
sha256sum tools.tar.gz
