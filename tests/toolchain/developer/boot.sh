#!/bin/bash
# Host driver for bsdtar and QEMU. Add the automated probe to a copy of the staged tree.
set -euo pipefail
export COPYFILE_DISABLE=1
dir=$(cd "$(dirname "$0")" && pwd)
arch=${1:?architecture}
kernel=${2:?Linux kernel image}
dev=${3:?development stage}
out=${4:?fresh run directory}
disk=()
ram=3072
product=
case $arch in
    aarch64) machine=virt cpu=cortex-a72 console=ttyAMA0 device=virtio-blk-device
        if [[ ${HVF:-0} == 1 ]];then cpu=host;fi;;
    x86_64) machine=q35 cpu=max console=ttyS0 device=virtio-blk-pci;;
    *) exit 2;;
esac
mkdir "$out"
root=$out/overlay
mkdir -p "$root/etc" "$root/work"
dev=$(cd "$dev" && pwd)
cp "$dev/gcc-tools"/{target,gcc-probe.c,glibc-probe.c,uapi.sha256} "$root/work/"
cp "$dir/build.sh" "$root/"
if [[ -f $dev/gcc-tools/binutils.sha256 ]]; then
    cp "$dev/gcc-tools/binutils.sha256" "$root/work/"
fi
if [[ -f $dev/gcc-tools/gcc.sha256 ]]; then
    cp "$dev/gcc-tools/gcc.sha256" "$dir/probe.cc" "$root/work/"
fi
timeout=120m
if [[ -n ${5:-} && ${5##*/} == kernel.tar.gz ]]; then
    product=kernel
    ram=8192
    size=64
    cp "$dir/kernel.sh" "$dir"/../../module-tools/{guest.sh,guest-products.sh,guest.config} "$root/work/"
    if [[ ${EXTENDED_MODULES:-0} == 1 ]]; then
        cat "$dir/../../module-tools/extended.config" >>"$root/work/guest.config"
    fi
    if [[ $arch == x86_64 ]]; then
        timeout=360m
        python3 -B "$dir/source-parts.py" "$5" "$root/work/parts"
        printf '%s\n' CONFIG_SMP=y CONFIG_NR_CPUS=8 >>"$root/work/guest.config"
    else
        cp "$5" "$root/work/"
    fi
elif [[ -n ${5:-} && ${5##*/} == binutils-2.42.tar.xz ]]; then
    product=binutils
    size=64
    ram=6144
    timeout=360m
    cp "$dir/../binutils.sh" "$dir/../binutils-installed.sh" "$dir/binutils-build.sh" "$5" "$root/work/"
elif [[ -n ${5:-} && ${5##*/} == gcc-14.2.0.tar.xz ]]; then
    product=gcc
    size=256
    ram=16384
    timeout=1440m
    cp "$dir"/../gcc{,-awk,-installed,-products}.sh "$dir/gcc-build.sh" "$5" "$root/work/"
    cp "${6:?math sources}"/{gmp-6.3.0.tar.xz,mpfr-4.1.0.tar.bz2,mpc-1.2.1.tar.gz} "$root/work/"
    if [[ -f $root/work/gcc.sha256 ]]; then
        if [[ $# == 7 && $7 == --bootstrap ]]; then
            : >"$root/work/bootstrap.request"
        elif [[ $# != 6 ]]; then
            echo "native GCC rebuild takes no C++ seed" >&2
            exit 2
        fi
    else
        [[ $# == 7 && $7 != --bootstrap ]] || { echo "GCC requires an initial C++ seed" >&2; exit 2; }
        mkdir -p "$root/opt"
        cp -R "${7:?C++ seed}" "$root/opt/cxx"
        cp "$dir/probe.cc" "$root/work/"
    fi
elif [[ -n ${5:-} && ${5##*/} == Python-3.14.7.tgz ]]; then
    product=python
    size=64
    ram=6144
    timeout=360m
    cp "$dir/python-build.sh" "$5" "$root/work/"
elif [[ -n ${5:-} && ${5##*/} == glibc-2.39.tar.xz ]]; then
    product=glibc
    if [[ $# == 8 && $8 == --signal ]]; then
        product=signal
        cp "$dir/glibc-signal.c" "$root/work/"
    else
        [[ $# == 7 ]] || exit 2
    fi
    size=64
    ram=8192
    timeout=600m
    cp "$dir"/../glibc{,-awk,-products,-installed}.sh "$dir/../glibc-configure.py" \
        "$dir/glibc-build.sh" "$5" "${6:?CPython tarball}" "${7:?collected interpreter}/python3" "$root/work/"
    (cd "$root/work" && shasum -a 256 python3 >python.sha256)
elif [[ -n ${5:-} ]]; then
    product=math
    size=16
    cp "$dir/math.sh" "$root/work/"
    cp "$5"/{mpfr-4.1.0.tar.bz2,mpc-1.2.1.tar.gz,gmp-6.3.0.tar.xz} "$root/work/"
fi
sed "s/20m/$timeout/" "$dir/../guest/init.toml" >"$root/etc/init.toml"
if [[ -n $product && $product != signal ]]; then
    serial=RB$(printf %s "$product" | tr a-z A-Z)
    dd if=/dev/zero of="$out/$product.raw" bs=1048576 count="$size" 2>/dev/null
    disk=(-drive "if=none,id=result,format=raw,file=$out/$product.raw" -device "$device,drive=result,serial=$serial")
fi
printf '#mtree\ndev type=dir mode=0755 uid=0 gid=0\ndev/console type=char mode=0600 uid=0 gid=0 device=native,5,1\n' >"$out/console.mtree"
bsdtar --format=newc --uid 0 --gid 0 -cf - "@$out/console.mtree" -C "$dev/root" . "@$dev/uapi.tar.gz" |gzip -1 >"$out/system.gz"
bsdtar --format=newc --uid 0 --gid 0 -cf - -C "$root" . |gzip -1 >>"$out/system.gz"
log=$out/serial.log
accel=tcg
if [[ $cpu == host ]];then accel=hvf;fi
# Parse the launch and all checks together. A long build can outlive edits
# to this driver, and Bash otherwise resumes reading at an old file offset.
{
    "qemu-system-$arch" -machine "$machine" -cpu "$cpu" -accel "$accel" -smp 6 -m "$ram" \
        -nic none -display none -monitor none -serial "file:$log" -no-reboot \
        -kernel "$kernel" -initrd "$out/system.gz" ${disk[@]+"${disk[@]}"} \
        -append "console=$console rdinit=/init rustbox.developer=1 lsm=landlock panic=1"
    grep -F "DEVELOPER_PASS $arch-" "$log"
    grep -F 'Unmount helper completed' "$log"
    grep -F 'reboot: Power down' "$log"
    if grep -F 'DEVELOPER_FAIL' "$log"; then exit 1; fi
    if [[ $product == kernel && $arch == x86_64 ]]; then
        grep -F 'OBJTOOL_LIBELF_PASS' "$log"
        grep -F 'KERNEL_SOURCES_PASS ' "$log"
    fi
    if [[ $product == signal ]]; then
        grep -F "SIGNAL_PASS $arch" "$log"
    elif [[ -n $product ]]; then
        grep -F "${serial#RB}_PASS " "$log"
    fi
    exit 0
}
