#!/bin/bash
# Install the three built binutils components in a fresh private DESTDIR.
set -euo pipefail
export RUSTBOX_GCC_BIN
RUSTBOX_GCC_BIN=$(realpath "${1:?Rustbox bin}")
work=$(realpath "${2:?binutils build}")
dest=$(realpath -m "${3:?new installation directory}")
mkdir "$dest"
cd "$work"
export TMPDIR=$PWD/tmp PATH="$PWD/awk-tools:$RUSTBOX_GCC_BIN:$PWD/bootstrap"
export LC_ALL=C SHELL=/bin/bash CONFIG_SHELL=/bin/bash
export DESTDIR="$dest"
unset MAKEFLAGS MFLAGS
make -C obj -j"${JOBS:-3}" DESTDIR="$dest" "MAKEOVERRIDES=MANS= man_MANS= INFO_DEPS= DESTDIR=$dest" \
    install-binutils install-gas install-ld >install.log 2>&1 || {
    tail -25 install.log >&2
    exit 1
}
if grep -E '(g?awk|rustbox-awk): |Error [0-9]+ \(ignored\)|command not found' install.log >&2; then exit 1; fi
bin=$dest/usr/local/bin
cd "$dest"
for tool in as ld ar nm objdump objcopy strip readelf; do
    "$bin/$tool" --version >tool.version
    head -1 tool.version | grep -F '2.42'
done
rm tool.version
"$bin/as" -o check.o "$work/obj/check.s"
"$bin/ar" rcs check.a check.o
"$bin/ld" -e start --defsym test=start+16 -o check check.a
"$bin/nm" check | grep -E ' [Tt] start$'
cmp check "$work/obj/check2"
rm check.o check.a check
echo BINUTILS_INSTALL_PASS
