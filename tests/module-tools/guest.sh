#!/bin/bash
# Disposable native Linux build tree with no host utility directory on PATH.
set -euo pipefail
bin=$(realpath "${1:?staged usr/bin}")
src=$(realpath "${2:?Linux 6.12 source}")
out=${3:?new build directory}
cfg=$(realpath "$(dirname "$0")/guest.config")
case $(uname -m) in
    aarch64) arch=arm64; image=Image ;;
    x86_64) arch=x86; image=bzImage ;;
    *) exit 2 ;;
esac
mkdir "$out"
cd "$out"
mkdir bootstrap tmp obj
if [[ $arch == arm64 ]]; then
    # QEMU virt needs the PL031 to avoid epoch-zero writes to ext4.
    cp "$cfg" arm64.config
    printf '%s\n' CONFIG_RTC_HCTOSYS=y CONFIG_RTC_DRV_PL031=y CONFIG_RTC_DRV_CMOS=y >>arm64.config
    cfg=$PWD/arm64.config
fi
tools=(bash sh make gcc cc as ld)
if [[ ${4:-} == --developer ]]; then
    [[ $bin == /usr/bin && ! -e /usr/bin/perl && ! -e /usr/bin/python3 ]]
else
    tools+=(perl python3)
fi
for cmd in "${tools[@]}";do
    path=/usr/bin/$cmd
    if [[ $cmd == sh ]];then path=/bin/bash;fi
    test -x "$path"
    if [[ ${4:-} != --developer ]]; then ln -s "$path" bootstrap/"$cmd"; fi
    echo "$cmd $path"
done
unset MAKEFLAGS KBUILD_OUTPUT KCONFIG_CONFIG KBUILD_KCONFIG KCONFIG_DEFCONFIG_LIST
export PATH="$bin:$PWD/bootstrap" LC_ALL=C SHELL=/bin/bash TMPDIR="$PWD/tmp"
if [[ ${4:-} == --developer ]]; then export PATH="$bin";fi
export KBUILD_BUILD_USER=rustbox KBUILD_BUILD_HOST=linux KBUILD_BUILD_TIMESTAMP='Sun Dec 13 00:00:00 UTC 2026'
make_kernel() {
    make -C "$src" O="$PWD/obj" ARCH="$arch" SHELL=/bin/bash -j"${JOBS:-3}" \
        YACC="$bin/bison" LEX="$bin/flex" DEPMOD="$bin/depmod" INSTALL_MOD_PATH="$PWD/root" "$@"
}
make_kernel KCONFIG_ALLCONFIG="$cfg" allnoconfig
for feature in DEVTMPFS TMPFS CGROUPS BLK_DEV_INITRD RD_GZIP TTY MODULE_UNLOAD MODVERSIONS SECCOMP SECURITY_LANDLOCK VIRTIO_BLK EXT4_FS;do
    grep -qx "CONFIG_$feature=y" obj/.config || { echo "missing $feature";exit 1; }
done
for feature in BLK_DEV_RAM FAT_FS MSDOS_FS VFAT_FS DUMMY; do
    grep -qx "CONFIG_$feature=m" obj/.config || { echo "missing $feature";exit 1; }
done
if [[ $arch == arm64 ]]; then
    grep -qx CONFIG_RTC_DRV_PL031=y obj/.config
    grep -qx CONFIG_RTC_HCTOSYS=y obj/.config
fi
make_kernel "$image" modules
make_kernel modules_install
release=$(cat obj/include/config/kernel.release)
test "$release" = 6.12.0
tree=root/lib/modules/"$release"
test -s "$tree/modules.dep"
test -s obj/arch/"$arch"/boot/"$image"
test -s obj/Module.symvers
test -s obj/System.map
test "$(modinfo -F name "$tree/kernel/drivers/block/brd.ko")" = brd
grep -q '^kernel/drivers/block/brd.ko:' "$tree/modules.dep"
sha256sum obj/.config obj/arch/"$arch"/boot/"$image" "$tree/kernel/drivers/block/brd.ko"
echo "KBUILD_PASS $arch $release"
