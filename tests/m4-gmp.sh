#!/bin/sh
# Run inside a fresh GNU GMP 6.3.0 source tree with a staged bin directory.
set -eu
export LC_ALL=C
M4=$(realpath "${1:?installed bin directory}/m4")
export M4
test ! "$M4" -ef /usr/bin/m4
./configure --disable-shared --disable-cxx --build="$(uname -m)-unknown-linux-gnu" >build.log 2>&1 || { tail -35 build.log; exit 1; }
cd mpn
grep -Fx "M4 = $M4" Makefile
count=0
for f in *.asm; do
    op=${f%.asm}
    /usr/bin/m4 "-DOPERATION_$op" "$f" >ref.s
    "$M4" "-DOPERATION_$op" "$f" >rb.s
    cmp ref.s rb.s || { echo "$f"; exit 1; }
    count=$((count+1))
done
echo "matched $count GMP asm sources"
make add_n.o sub_n.o
readelf -h add_n.o sub_n.o | grep Machine
cd ..
jobs=${JOBS:-4}
for goal in all check; do
    if ! make -j"$jobs" "$goal" >"$goal.log" 2>&1; then
        tail -60 "$goal.log"
        exit 1
    fi
    echo "GMP $goal passed"
done
test -s .libs/libgmp.a
wc -c .libs/libgmp.a
grep '^SKIP: ' check.log || :
grep -E '^# (TOTAL|PASS|SKIP|FAIL|ERROR):' check.log | awk '{count[$2]+=$3} END {for (key in count) print key, count[key]}'
