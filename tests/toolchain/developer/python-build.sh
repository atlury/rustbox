#!/bin/bash
# Build the interpreter for upstream glibc generators without a seed Python.
set -euo pipefail
[[ $(</sys/block/vda/serial) == RBPYTHON && $(</sys/block/vda/size) == 131072 ]]
export PATH=/usr/bin SOURCE_DATE_EPOCH=1704067200
if command -v python3; then exit 1; fi
echo '62859805f6fdf25e2bcbf3fa3217801e1996887ca33e6a2af80674bdfa2dbe07  Python-3.14.7.tgz' | sha256sum -c -
echo PYTHON_EXTRACT
tar xzf Python-3.14.7.tgz
echo PYTHON_BUILD
(
    cd Python-3.14.7
    # makesetup adds a literal r operand. Pass its generated script explicitly.
    sed -i 's|sed -f \$sedf \$makepre|sed -e "$(cat "$sedf")" "$makepre"|' Modules/makesetup
    grep -F 'sed -e "$(cat "$sedf")" "$makepre"' Modules/makesetup
    # Replay a fixed all-static template against the original GNU sed outputs.
    mkdir -p ../check/Modules
    cp Modules/{makesetup,config.c.in,Setup} ../check/Modules/
    cp Makefile.pre.in ../check/Makefile.pre
    sed 's/@MODULE_PWD_TRUE@//' Modules/Setup.bootstrap.in >../check/Setup.bootstrap
    sed -e 's/@MODULE__CTYPES_MALLOC_CLOSURE@//' -e 's/@MODULE_BUILDTYPE@/static/' \
        -e 's/^@MODULE_[A-Z0-9_]*_TRUE@//' Modules/Setup.stdlib.in >../check/Setup.stdlib
    (cd ../check && bash Modules/makesetup Setup.bootstrap Setup.stdlib Modules/Setup && sha256sum -c -) <<'SUMS'
b2d84d35f4810c7245b48d29839c741e8fe5e0f18877801b76e6df76a5660bda  Makefile
fa0e02155f41bbef8f236d5aa751f1779dfa2a5252c35694df9d1df1a00a5e16  config.c
SUMS
    MODULE_BUILDTYPE=static CFLAGS="-Os -pipe" bash configure --disable-test-modules --without-ensurepip >config.out 2>&1 || {
        tail -30 config.out
        exit 1
    }
    if grep -E 'command not found|unsupported option|Linux errno|denied|^awk:|^sed:' config.out; then exit 1; fi
    echo PYTHON_CONFIGURED
    make -j6 python >build.out 2>&1 || { tail -30 build.out; exit 1; }
    strip -o ../python3 python
)
export PYTHONHOME=$PWD/Python-3.14.7 PYTHONPATH=$PWD/Python-3.14.7/Lib
test "$(./python3 -B --version)" = "Python 3.14.7"
./python3 -B - <<'PY'
import argparse, subprocess, tempfile, pathlib, sys
assert sys.version_info[:3] == (3, 14, 7)
with tempfile.TemporaryDirectory() as d:
    out = pathlib.Path(d) / 'test'
    subprocess.run(['gcc', '-x', 'c', '-', '-o', out], input=b'int main(void){return 0;}', check=True)
    subprocess.run([out], check=True)
print('PYTHON_GCC_PASS')
PY
sha256sum python3
tar czf python-out.tar.gz python3
size=$(stat -c %s python-out.tar.gz)
((size > 0 && size < 67108864))
sha256sum python-out.tar.gz
cat python-out.tar.gz >/dev/vda
sync
echo "PYTHON_PASS $size"
