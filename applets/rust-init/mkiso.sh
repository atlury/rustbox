#!/bin/sh
# mkiso.sh — Build a bootable hybrid ISO image.
#
# Creates an ISO that can be:
#   - Written to USB with: dd if=agentos.iso of=/dev/sdX bs=4M
#   - Booted in qemu: qemu-system-x86_64 -cdrom agentos.iso
#   - Burned to CD/DVD
#
# The ISO supports both BIOS (isolinux) and UEFI (GRUB) boot.
# It can boot in two modes:
#   - Live (diskless): boot from ISO into RAM, run rust-init setup
#   - Install: boot live, then run rust-init install-disk /dev/sdX
#
# Usage:
#   ./mkiso.sh <rootfs> <output.iso> [diskless|erofs]
#
# Examples:
#   ./mkiso.sh /root/bootstrap-gcc/chroot images/agentos.iso diskless
#   ./mkiso.sh /root/bootstrap-gcc/chroot images/agentos.iso erofs
#
set -eu

die() { echo "ERROR: $*" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUST_INIT_BIN="${RUST_INIT_BIN:-${SCRIPT_DIR}/target/release/rust-init}"

ROOTFS="${1:-}"
OUTPUT="${2:-}"
BOOT_MODE="${3:-diskless}"

if [ -z "$ROOTFS" ] || [ -z "$OUTPUT" ]; then
    echo "Usage: $0 <rootfs-dir> <output.iso> [diskless|erofs]"
    echo ""
    echo "Examples:"
    echo "  $0 /root/bootstrap-gcc/chroot images/agentos.iso diskless"
    echo "  $0 /root/bootstrap-gcc/chroot images/agentos.iso erofs"
    exit 1
fi

[ -d "$ROOTFS" ] || die "rootfs not found: $ROOTFS"
[ -f "$RUST_INIT_BIN" ] || die "rust-init not found: $RUST_INIT_BIN (run: cargo build --release)"

# Check for ISO creation tool
ISO_TOOL=""
if command -v xorrisofs >/dev/null 2>&1; then
    ISO_TOOL="xorrisofs"
elif command -v mkisofs >/dev/null 2>&1; then
    ISO_TOOL="mkisofs"
elif command -v genisoimage >/dev/null 2>&1; then
    ISO_TOOL="genisoimage"
else
    die "no ISO creation tool found (install xorriso, cdrtools, or genisoimage)"
fi

echo "=== Building bootable ISO ==="
echo "  Rootfs:    $ROOTFS"
echo "  Output:    $OUTPUT"
echo "  Boot mode: $BOOT_MODE"
echo "  ISO tool:  $ISO_TOOL"
echo ""

STAGING="$(mktemp -d)"
trap "rm -rf '$STAGING'" EXIT

ARCH="$(uname -m)"

# ── 1. Find kernel ──
KERNEL=""
for k in "$ROOTFS"/boot/vmlinuz-* "$ROOTFS"/boot/vmlinuz; do
    if [ -f "$k" ]; then
        KERNEL="$k"
        break
    fi
done
[ -n "$KERNEL" ] || die "no kernel found in $ROOTFS/boot/"

mkdir -p "$STAGING/boot"
cp "$KERNEL" "$STAGING/boot/vmlinuz"

# ── 2. Build initramfs ──
echo "  Building initramfs..."
INITRAMFS_DIR="$(mktemp -d)"

mkdir -p "$INITRAMFS_DIR"/{bin,sbin,dev,proc,sys,run,tmp,media,etc,lib,sysroot}

# rust-init as /init
cp "$RUST_INIT_BIN" "$INITRAMFS_DIR/init"
chmod 755 "$INITRAMFS_DIR/init"
cp "$RUST_INIT_BIN" "$INITRAMFS_DIR/sbin/rust-init"
chmod 755 "$INITRAMFS_DIR/sbin/rust-init"

# busybox
for bb in "$ROOTFS/bin/busybox" "/bin/busybox"; do
    if [ -f "$bb" ]; then
        cp "$bb" "$INITRAMFS_DIR/bin/busybox"
        chmod 755 "$INITRAMFS_DIR/bin/busybox"
        for cmd in sh mount umount tar mkdir ln cat mdev modprobe \
                   ip udhcpc syslogd klogd getty hwclock sysctl \
                   blkid losetup switch_root; do
            ln -sf busybox "$INITRAMFS_DIR/bin/$cmd"
        done
        break
    fi
done

cat > "$INITRAMFS_DIR/etc/init.toml" <<TOML
[system]
hostname = "agentos"
boot_mode = "$BOOT_MODE"
parallel = true

[commit]
include = ["/etc", "/root"]
exclude = ["/etc/init.d"]
media = ""
backup_limit = 3
TOML

(cd "$INITRAMFS_DIR" && find . | cpio -o -H newc --quiet 2>/dev/null) | gzip -9 > "$STAGING/boot/initramfs"
rm -rf "$INITRAMFS_DIR"

# ── 3. Mode-specific content ──
case "$BOOT_MODE" in
    diskless)
        echo "  Building Alpine-compatible diskless layout..."

        # Build modloop
        KVER=""
        for d in "$ROOTFS"/lib/modules/*/; do
            [ -d "$d" ] && KVER="$(basename "$d")" && break
        done
        if [ -n "$KVER" ] && command -v mksquashfs >/dev/null 2>&1; then
            MODLOOP_DIR="$(mktemp -d)"
            mkdir -p "$MODLOOP_DIR/modules"
            [ -d "$ROOTFS/lib/modules/$KVER" ] && cp -a "$ROOTFS/lib/modules/$KVER" "$MODLOOP_DIR/modules/"
            [ -d "$ROOTFS/lib/firmware" ] && cp -a "$ROOTFS/lib/firmware" "$MODLOOP_DIR/modules/firmware"
            mksquashfs "$MODLOOP_DIR" "$STAGING/boot/modloop" -comp zstd -noappend -quiet 2>/dev/null || \
            mksquashfs "$MODLOOP_DIR" "$STAGING/boot/modloop" -comp gzip -noappend -quiet 2>/dev/null || true
            rm -rf "$MODLOOP_DIR"
        fi

        # Cache packages
        mkdir -p "$STAGING/apks/$ARCH"
        for cache_dir in "$ROOTFS/etc/apk/cache" "$ROOTFS/var/cache/apk"; do
            if [ -d "$cache_dir" ]; then
                cp "$cache_dir"/*.apk "$STAGING/apks/$ARCH/" 2>/dev/null || true
            fi
        done
        touch "$STAGING/.boot_repository"
        ;;

    erofs)
        echo "  Building EROFS/squashfs base image..."
        if command -v mkfs.erofs >/dev/null 2>&1; then
            mkfs.erofs "$STAGING/base.erofs" "$ROOTFS" || die "mkfs.erofs failed"
        elif command -v mksquashfs >/dev/null 2>&1; then
            mksquashfs "$ROOTFS" "$STAGING/base.sqfs" -comp zstd -noappend -quiet || die "mksquashfs failed"
        else
            die "need mkfs.erofs or mksquashfs for erofs mode"
        fi
        ;;
esac

# ── 4. Syslinux (BIOS boot) ──
echo "  Setting up BIOS boot (isolinux)..."
mkdir -p "$STAGING/boot/syslinux"

# Build kernel cmdline based on mode
CMDLINE="modules=loop,squashfs,sd-mod,usb-storage noquiet console=tty0 console=ttyS0,115200"
if [ "$BOOT_MODE" = "erofs" ]; then
    CMDLINE="$CMDLINE boot_mode=erofs"
fi

cat > "$STAGING/boot/syslinux/isolinux.cfg" <<SYSLINUX
UI menu.c32
PROMPT 0
TIMEOUT 30
DEFAULT live

MENU TITLE AgentOS Boot Menu

LABEL live
  MENU LABEL AgentOS (live)
  KERNEL /boot/vmlinuz
  INITRD /boot/initramfs
  APPEND $CMDLINE

LABEL single
  MENU LABEL AgentOS (single user)
  KERNEL /boot/vmlinuz
  INITRD /boot/initramfs
  APPEND $CMDLINE single
SYSLINUX

# Copy isolinux binaries
for syslinux_dir in /usr/share/syslinux /usr/lib/syslinux/bios "$ROOTFS/usr/share/syslinux"; do
    if [ -d "$syslinux_dir" ]; then
        cp "$syslinux_dir/isolinux.bin" "$STAGING/boot/syslinux/" 2>/dev/null || true
        cp "$syslinux_dir/ldlinux.c32" "$STAGING/boot/syslinux/" 2>/dev/null || true
        cp "$syslinux_dir/menu.c32" "$STAGING/boot/syslinux/" 2>/dev/null || true
        cp "$syslinux_dir/libutil.c32" "$STAGING/boot/syslinux/" 2>/dev/null || true
        cp "$syslinux_dir/libcom32.c32" "$STAGING/boot/syslinux/" 2>/dev/null || true
        cp "$syslinux_dir/isohdpfx.bin" "$STAGING/boot/syslinux/" 2>/dev/null || true
        break
    fi
done

# ── 5. GRUB EFI boot ──
echo "  Setting up UEFI boot (GRUB)..."
mkdir -p "$STAGING/EFI/BOOT"

# Create GRUB config
mkdir -p "$STAGING/boot/grub"
cat > "$STAGING/boot/grub/grub.cfg" <<GRUB
set timeout=3
set default=0

menuentry "AgentOS (live)" {
    linux /boot/vmlinuz $CMDLINE
    initrd /boot/initramfs
}

menuentry "AgentOS (single user)" {
    linux /boot/vmlinuz $CMDLINE single
    initrd /boot/initramfs
}
GRUB

# Create EFI boot image
if command -v grub-mkimage >/dev/null 2>&1; then
    grub-mkimage -o "$STAGING/EFI/BOOT/BOOTX64.EFI" \
        -O x86_64-efi -p /boot/grub \
        part_gpt part_msdos fat ext2 iso9660 \
        normal boot linux search search_fs_file \
        configfile echo cat 2>/dev/null || true
elif [ -f /usr/lib/grub/x86_64-efi/grub.efi ]; then
    cp /usr/lib/grub/x86_64-efi/grub.efi "$STAGING/EFI/BOOT/BOOTX64.EFI"
elif [ -f "$ROOTFS/usr/lib/grub/x86_64-efi/grub.efi" ]; then
    cp "$ROOTFS/usr/lib/grub/x86_64-efi/grub.efi" "$STAGING/EFI/BOOT/BOOTX64.EFI"
fi

# Create EFI system partition image for embedding in ISO
EFI_IMG=""
if [ -f "$STAGING/EFI/BOOT/BOOTX64.EFI" ]; then
    EFI_IMG="$STAGING/boot/efi.img"
    # Size: EFI binary + grub.cfg + padding
    EFI_SIZE=$(( $(du -sk "$STAGING/EFI" | cut -f1) + $(du -sk "$STAGING/boot/grub" | cut -f1) + 1024 ))
    dd if=/dev/zero of="$EFI_IMG" bs=1K count="$EFI_SIZE" 2>/dev/null
    mkfs.vfat "$EFI_IMG" >/dev/null 2>&1 || true

    # Mount and populate
    EFI_MNT="$(mktemp -d)"
    if mount -o loop "$EFI_IMG" "$EFI_MNT" 2>/dev/null; then
        mkdir -p "$EFI_MNT/EFI/BOOT"
        cp "$STAGING/EFI/BOOT/BOOTX64.EFI" "$EFI_MNT/EFI/BOOT/"
        mkdir -p "$EFI_MNT/boot/grub"
        cp "$STAGING/boot/grub/grub.cfg" "$EFI_MNT/boot/grub/"
        umount "$EFI_MNT"
    fi
    rmdir "$EFI_MNT" 2>/dev/null || true
fi

# ── 6. Build ISO ──
echo "  Building ISO..."

ISO_ARGS=""
case "$ISO_TOOL" in
    xorrisofs)
        # Hybrid ISO: bootable as both CD and USB
        ISO_ARGS="-o $OUTPUT"
        ISO_ARGS="$ISO_ARGS -R -J -joliet-long"
        ISO_ARGS="$ISO_ARGS -V AGENTOS"
        # BIOS boot via isolinux
        if [ -f "$STAGING/boot/syslinux/isolinux.bin" ]; then
            ISO_ARGS="$ISO_ARGS -b boot/syslinux/isolinux.bin"
            ISO_ARGS="$ISO_ARGS -c boot/syslinux/boot.cat"
            ISO_ARGS="$ISO_ARGS -no-emul-boot -boot-load-size 4 -boot-info-table"
            # Hybrid MBR for USB boot
            if [ -f "$STAGING/boot/syslinux/isohdpfx.bin" ]; then
                ISO_ARGS="$ISO_ARGS -isohybrid-mbr $STAGING/boot/syslinux/isohdpfx.bin"
            fi
        fi
        # EFI boot
        if [ -n "$EFI_IMG" ] && [ -f "$EFI_IMG" ]; then
            ISO_ARGS="$ISO_ARGS -eltorito-alt-boot -e boot/efi.img -no-emul-boot -isohybrid-gpt-basdat"
        fi
        # shellcheck disable=SC2086
        $ISO_TOOL $ISO_ARGS "$STAGING"
        ;;
    mkisofs|genisoimage)
        ISO_ARGS="-o $OUTPUT"
        ISO_ARGS="$ISO_ARGS -R -J -V AGENTOS"
        if [ -f "$STAGING/boot/syslinux/isolinux.bin" ]; then
            ISO_ARGS="$ISO_ARGS -b boot/syslinux/isolinux.bin"
            ISO_ARGS="$ISO_ARGS -c boot/syslinux/boot.cat"
            ISO_ARGS="$ISO_ARGS -no-emul-boot -boot-load-size 4 -boot-info-table"
        fi
        if [ -n "$EFI_IMG" ] && [ -f "$EFI_IMG" ]; then
            ISO_ARGS="$ISO_ARGS -eltorito-alt-boot -e boot/efi.img -no-emul-boot"
        fi
        # shellcheck disable=SC2086
        $ISO_TOOL $ISO_ARGS "$STAGING"
        ;;
esac

rm -rf "$STAGING"
trap - EXIT

ISO_SIZE="$(du -sh "$OUTPUT" | cut -f1)"
echo ""
echo "=== Done: $OUTPUT ($ISO_SIZE) ==="
echo ""
echo "  Test with qemu (BIOS):"
echo "    qemu-system-x86_64 -m 4G -cdrom $OUTPUT -nographic \\"
echo "      -append 'console=ttyS0'"
echo ""
echo "  Test with qemu (UEFI):"
echo "    qemu-system-x86_64 -m 4G -cdrom $OUTPUT \\"
echo "      -bios /usr/share/OVMF/OVMF_CODE.fd -nographic"
echo ""
echo "  Write to USB:"
echo "    dd if=$OUTPUT of=/dev/sdX bs=4M status=progress"
echo ""
echo "  After booting, install to disk with:"
echo "    rust-init install-disk /dev/sdX"
