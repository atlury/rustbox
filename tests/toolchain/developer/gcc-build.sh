#!/bin/bash
# Only inside an isolated developer guest. Keep the C++ seed outside the output tree.
set -euo pipefail
[[ $(</sys/block/vda/serial) == RBGCC && $(</sys/block/vda/size) == 524288 ]]
trap 'echo "GCC_FAIL $LINENO"' ERR
export PATH=/usr/bin JOBS=6 WITH_CXX=1 MAKEINFO=false
target=$(gcc -dumpmachine)
sha256sum -c - <<'SUMS'
a7b39bc69cbf9e25826c5a60ab26477001f7c08d85cec04bc0e29cabed6f3cc9  gcc-14.2.0.tar.xz
a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898  gmp-6.3.0.tar.xz
feced2d430dd5a97805fa289fed3fc8ff2b094c02d05287fd6133e7f1f0ec926  mpfr-4.1.0.tar.bz2
17503d2c395dfcf106b622dc142683c1199431d095367c6aacba6eec30340459  mpc-1.2.1.tar.gz
SUMS
test ! -e /usr/bin/g++
cat >/usr/bin/g++ <<'SEED'
#!/bin/bash
export LD_LIBRARY_PATH=/opt/cxx
# Match the native C driver's non-PIE default when linking build generators.
exec /opt/cxx/driver -no-pie -fno-pie -fno-use-linker-plugin -B/opt/cxx/ -B/usr/bin/ \
    -B/usr/local/lib/gcc/"$(gcc -dumpmachine)"/14.2.0/ -L/usr/local/lib64 \
    -nostdinc++ -isystem /opt/cxx/headers -isystem /opt/cxx/target \
    -isystem /opt/cxx/headers/backward -static-libstdc++ -static-libgcc "$@"
SEED
chmod +x /usr/bin/g++
cat >probe.cc <<'SRC'
#include <algorithm>
#include <vector>
#include <iostream>
#include <thread>
int main() {
    std::vector<int> v{3,1,2};
    std::thread t([&]{std::sort(v.begin(), v.end());});
    t.join();
    if (v != std::vector<int>{1,2,3}) return 1;
    try { throw v.at(2); }
    catch (int n) { std::cout << n << '\n'; }
}
SRC
g++ -O1 -pthread probe.cc -o seed
test "$(./seed)" = 3
echo GCC_SEED_PASS
# Generate gmp.h for the installed ABI. The other two headers ship ready to use.
mkdir -p /opt/math/include "/opt/math/lib/$target"
tar xf gmp-6.3.0.tar.xz
tar xf mpfr-4.1.0.tar.bz2 mpfr-4.1.0/src/mpfr.h
tar xf mpc-1.2.1.tar.gz mpc-1.2.1/src/mpc.h
(cd gmp-6.3.0 && M4=/usr/bin/m4 bash configure --build="$target" --disable-cxx --prefix=/opt/math --disable-static --enable-shared >../math.log 2>&1) || { tail -15 math.log; exit 1; }
cp gmp-6.3.0/gmp.h mpfr-4.1.0/src/mpfr.h mpc-1.2.1/src/mpc.h /opt/math/include/
for lib in libgmp.so.10 libmpfr.so.6 libmpc.so.3;do
    ln -s "../$lib" "/opt/math/lib/$target/${lib%.*}"
done
echo GCC_EXTRACT
tar xf gcc-14.2.0.tar.xz
echo GCC_BUILD
bash gcc.sh /usr/bin gcc-14.2.0 build /opt/math --rustbox
echo GCC_INSTALL
bash gcc-installed.sh /usr/bin build installed
prefix=$PWD/installed/usr/local
test "$("$prefix/bin/g++" -print-prog-name=cc1plus)" -ef "$prefix/libexec/gcc/$target/14.2.0/cc1plus"
"$prefix/bin/g++" -O2 -pthread probe.cc -o cxx
export LD_LIBRARY_PATH="$prefix/lib64"
ld.so --list ./cxx |tee loaded
grep -F "libstdc++.so.6 => $prefix/lib64/" loaded
test "$(./cxx)" = 3
echo GCC_CXX_PASS
(cd installed && find usr/local -type f -print0 | xargs -0 sha256sum)
tar czf gcc-out.tar.gz -C installed usr/local
size=$(stat -c %s gcc-out.tar.gz)
((size > 0 && size < 268435456))
sha256sum gcc-out.tar.gz
cat gcc-out.tar.gz >/dev/vda
sync
echo "GCC_PASS $size"
