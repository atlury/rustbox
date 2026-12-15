#!/bin/bash
set -euo pipefail
[[ -f glibc-signal.c || ( $(</sys/block/vda/serial) == RBGLIBC && $(</sys/block/vda/size) == 131072 ) ]]
export PATH=/usr/bin
sha256sum -c python.sha256
sha256sum python3
sha256sum -c - <<'SUMS'
62859805f6fdf25e2bcbf3fa3217801e1996887ca33e6a2af80674bdfa2dbe07  Python-3.14.7.tgz
f77bd47cf8170c57365ae7bf86696c118adb3b120d3259c64c502d3dc1e2d926  glibc-2.39.tar.xz
SUMS
echo GLIBC_EXTRACT
tar xzf Python-3.14.7.tgz Python-3.14.7/Lib
export PYTHONHOME=$PWD/Python-3.14.7 PYTHONPATH=$PWD/Python-3.14.7/Lib PYTHONDONTWRITEBYTECODE=1
test "$(./python3 --version)" = "Python 3.14.7"
tar xJf glibc-2.39.tar.xz
echo GLIBC_BUILD
if [[ -f glibc-signal.c ]]; then
    exec bash glibc.sh /usr/bin glibc-2.39 build --developer --signal
fi
JOBS=6 bash glibc.sh /usr/bin glibc-2.39 build --developer
echo GLIBC_CHECK
cd build/obj
export RUSTBOX_GLIBC_BIN=/usr/bin RUSTBOX_GLIBC_OBJ=$PWD PATH=/usr/bin:$PWD/../bootstrap
for t in string/tst-strlen malloc/tst-malloc stdlib/tst-bsearch stdlib/tst-strtod \
    stdio-common/tst-printf nptl/tst-mutex1 nptl/tst-once1 elf/tst-tls1; do
    make -s -j6 test t="$t" BISON=bison >../test.log 2>&1 || { tail -30 ../test.log; exit 1; }
    grep -Fx "PASS: $t" "$t.test-result"
done
cd ../..
(cd build/sysroot && find . -type f -print0 | xargs -0 sha256sum)
tar czf glibc-out.tar.gz -C build/sysroot .
size=$(stat -c %s glibc-out.tar.gz)
((size > 0 && size < 67108864))
sha256sum glibc-out.tar.gz
cat glibc-out.tar.gz >/dev/vda
sync
echo "GLIBC_PASS $size"
