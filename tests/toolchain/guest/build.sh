#!/bin/bash
# Only inside the disposable, networkless ARM64 compiler guest.
set -e
grep -qw 'rdinit=/full/aarch64/usr/bin/rust-init' /proc/cmdline
test "$(readlink /proc/1/exe)" = /full/aarch64/usr/bin/rust-init
export PATH=/usr/bin HOME=/root SHELL=/bin/bash LC_ALL=C
exec </dev/console >/dev/console 2>&1
trap '/full/aarch64/usr/bin/rust-init poweroff' EXIT
mkdir -p /work /var/tmp /etc/alternatives /root
ln -sf /usr/bin/gcc /etc/alternatives/cc
ln -sf /full/aarch64/usr/bin/awk /etc/alternatives/awk
cd /work
echo GCC_GUEST_READY
tar xf /gcc-14.2.0.tar.xz
if JOBS=8 bash -x /tests/toolchain/gcc.sh /full/aarch64/usr/bin gcc-14.2.0 gcc1 /deps/usr --rustbox; then
 cat gcc1/probe.log
 grep -Ei "unsupported|not found|fatal error|Linux errno" gcc1/build.log | tail -15
 echo GCC_GUEST_PASS
else
 bash -x /tests/toolchain/gcc-products.sh gcc1 || true
 tail -8 gcc1/configure.log
 grep -E '^g?awk:|^make.*Error|^.*: (fatal )?error:' gcc1/build.log | head -12
 tail -6 gcc1/build.log |cut -c1-160
 grep -E 'unsupported|not found|error:|Error [1-9]|denied|Linux errno' gcc1/build.log | tail -16
 echo GCC_GUEST_FAIL
 exit 1
fi
JOBS=8 bash -x /tests/toolchain/gcc-installed.sh /full/aarch64/usr/bin gcc1 gcc-install
echo GCC_INSTALL_PASS
tar xf /binutils-2.42.tar.xz
JOBS=8 bash /tests/toolchain/binutils.sh /full/aarch64/usr/bin binutils-2.42 bin1 gcc1
echo BINUTILS_GUEST_PASS
if [[ -f /sysroot.tar.gz ]]; then
    mkdir sysroot
    /full/aarch64/usr/bin/tar xzf /sysroot.tar.gz -C sysroot
    bash -x /tests/toolchain/combined.sh /full/aarch64/usr/bin gcc-install bin1 sysroot gcc1/probe.c /glibc-probe.c combined
    if [[ -f /tests/toolchain/binutils-installed.sh ]]; then
        JOBS=8 bash /tests/toolchain/binutils-installed.sh /full/aarch64/usr/bin bin1 bin-install
        bash /tests/toolchain/combined.sh /full/aarch64/usr/bin gcc-install bin-install sysroot gcc1/probe.c /glibc-probe.c installed --installed
        echo INSTALLED_CONSUMER_PASS
    fi
fi
