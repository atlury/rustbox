#!/bin/bash
# Run on native Linux. Bootstrap links are the only additions to the staged PATH.
set -eu -o pipefail
src=$(realpath "$1")
bin=$(realpath "$2")
work=$(realpath "$3")
mkdir "$work"/{out,bootstrap,initramfs}
case $(uname -m) in
  aarch64) arch=arm64; image=Image.gz ;;
  x86_64) arch=x86_64; image=bzImage ;;
  *) exit 2 ;;
esac
for name in cc gcc make as ld bash sh; do
  exe=$name
  if [[ $name == sh ]]; then exe=bash; fi
  ln -s "$(command -v "$exe")" "$work/bootstrap/$name"
done
for name in gzip bzip2 xz zstd lz4 lz4c tar cpio; do
  [[ $(realpath "$bin/$name") == "$bin/"* ]]
done
# Build the initramfs from relative byte names through the staged cpio.
printf 'linux-6.12\n' > "$work/initramfs/marker"
(cd "$work/initramfs"; printf 'marker\0' | "$bin/cpio" -o -0 -H newc --reproducible) > "$work/root.cpio"
build() {
  env -i HOME="$work" LC_ALL=C PATH="$bin:$work/bootstrap" KBUILD_BUILD_USER=rustbox KBUILD_BUILD_HOST=qualify \
    make -C "$src" O="$work/out" ARCH="$arch" SHELL=/bin/bash "AR=$bin/ar --build-root $work/out" \
    -j6 "$@" 2>&1 | tee -a "$work/log"
    if grep -E 'not found|No such file or directory|^([a-z0-9]+): .*error|unsupported option|^awk:|^sed:|^grep:|^objcopy:' "$work/log"; then exit 1; fi
}
build allnoconfig
if [[ ${4:-} == --lz4-initramfs ]]; then
    "$src/scripts/config" --file "$work/out/.config" -e 64BIT -e BLK_DEV_INITRD \
        --set-str INITRAMFS_SOURCE "$work/root.cpio" -e RD_LZ4 -e INITRAMFS_COMPRESSION_LZ4
    build olddefconfig
    grep -qx 'CONFIG_INITRAMFS_COMPRESSION_LZ4=y' "$work/out/.config"
    build usr/
    "$bin/lz4cat" "$work/out/usr/initramfs_inc_data" | "$bin/cpio" -t | grep -Fx marker
    sha256sum "$work/out/usr/initramfs_inc_data"
    exit 0
fi
"$src/scripts/config" --file "$work/out/.config" -e 64BIT -e BLK_DEV_INITRD --set-str INITRAMFS_SOURCE "$work/root.cpio" -e RD_GZIP -e INITRAMFS_COMPRESSION_GZIP -e KERNEL_GZIP
build olddefconfig
grep -qx 'CONFIG_64BIT=y' "$work/out/.config"
build "$image"
cd "$work/out"
test -s vmlinux
case "$arch" in
  arm64) machine=AArch64;;
  x86_64) arch=x86; machine='Advanced Micro Devices X86-64';;
esac
readelf -h vmlinux | grep -F "$machine"
test -s "arch/$arch/boot/$image"
grep -qx 'CONFIG_INITRAMFS_COMPRESSION_GZIP=y' .config
"$bin/gzip" -t usr/initramfs_inc_data
"$bin/gzip" -dc usr/initramfs_inc_data | "$bin/cpio" -t | grep -Fx marker
sha256sum vmlinux "arch/$arch/boot/$image" usr/initramfs_inc_data
