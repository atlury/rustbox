#!/bin/bash
set -euo pipefail
[[ $(</sys/block/vda/serial) == RBBINUTILS && $(</sys/block/vda/size) == 131072 ]]
echo 'f6e4d41fd5fc778b06b7891457b3620da5ecea1006c6a4a41ae998109f85a800  binutils-2.42.tar.xz' | sha256sum -c -
echo BINUTILS_EXTRACT
tar xJf binutils-2.42.tar.xz
echo BINUTILS_BUILD
bash binutils.sh /usr/bin binutils-2.42 build --developer
bash binutils-installed.sh /usr/bin build installed
mkdir tools
for tool in as ld ar nm objdump objcopy strip readelf; do
    cp "installed/usr/local/bin/$tool" tools/
done
sha256sum tools/*
for tool in as ld; do
    test "$(gcc -B"$PWD/tools/" -print-prog-name="$tool")" -ef "tools/$tool"
done
gcc -B"$PWD/tools/" -O2 -pthread glibc-probe.c -o relinked
test "$(./relinked)" = 2.39
tar czf binutils-out.tar.gz tools
size=$(stat -c %s binutils-out.tar.gz)
((size > 0 && size < 67108864))
sha256sum binutils-out.tar.gz
cat binutils-out.tar.gz >/dev/vda
sync
echo "BINUTILS_PASS $size"
