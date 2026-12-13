#!/bin/sh
# mkinitramfs.sh — Build a minimal initramfs for sys-mode boot.
#
# This produces a tiny (~2MB) initramfs that:
#   1. Loads essential drivers (storage, filesystem)
#   2. Finds and mounts the root device from root= kernel parameter
#   3. Runs switch_root to hand off to /sbin/init (rust-init) on the real root
#
# Usage:
#   ./mkinitramfs.sh <rootfs> <output-file>
#   ./mkinitramfs.sh /root/bootstrap-gcc/chroot initramfs-sys.img
#
# The rootfs is used to find busybox and kernel modules.
# The initramfs is ONLY needed for sys-mode boot. For diskless mode,
# use mkimage.sh which packs the entire rootfs.
#
set -eu

die() { echo "ERROR: $*" >&2; exit 1; }

ROOTFS="${1:-}"
OUTPUT="${2:-initramfs-sys.img}"

if [ -z "$ROOTFS" ]; then
    echo "Usage: $0 <rootfs-dir> [output-file]"
    echo "  Creates a minimal initramfs for sys-mode boot."
    echo "  The rootfs provides busybox and kernel modules."
    exit 1
fi

[ -d "$ROOTFS" ] || die "rootfs not found: $ROOTFS"

STAGING="$(mktemp -d)"
trap "rm -rf '$STAGING'" EXIT

# Directory structure
mkdir -p "$STAGING"/{bin,sbin,dev,proc,sys,mnt/root,lib/modules,etc}

# Copy busybox (the only binary we need)
for bb in "$ROOTFS/bin/busybox" "/bin/busybox"; do
    if [ -f "$bb" ]; then
        cp "$bb" "$STAGING/bin/busybox"
        chmod 755 "$STAGING/bin/busybox"
        break
    fi
done
[ -f "$STAGING/bin/busybox" ] || die "busybox not found"

# Create essential symlinks
for cmd in sh mount umount switch_root mkdir mknod modprobe insmod \
           cat echo sleep blkid ls; do
    ln -sf busybox "$STAGING/bin/$cmd"
done

# Copy kernel modules for storage drivers
KVER=""
for d in "$ROOTFS"/lib/modules/*/; do
    if [ -d "$d" ]; then
        KVER="$(basename "$d")"
        break
    fi
done

if [ -n "$KVER" ]; then
    MODDIR="$ROOTFS/lib/modules/$KVER"
    DESTMOD="$STAGING/lib/modules/$KVER"
    mkdir -p "$DESTMOD"

    # Copy essential module categories
    for category in kernel/drivers/ata kernel/drivers/scsi kernel/drivers/block \
                    kernel/drivers/nvme kernel/drivers/mmc kernel/drivers/usb/storage \
                    kernel/drivers/virtio kernel/fs/ext4 kernel/fs/vfat kernel/fs/fat \
                    kernel/fs/nls kernel/lib; do
        src="$MODDIR/$category"
        if [ -d "$src" ]; then
            mkdir -p "$DESTMOD/$category"
            cp -r "$src"/* "$DESTMOD/$category/" 2>/dev/null || true
        fi
    done

    # Copy modules.dep and friends
    for f in modules.dep modules.dep.bin modules.alias modules.alias.bin \
             modules.symbols modules.symbols.bin modules.builtin \
             modules.builtin.bin modules.order modules.builtin.modinfo; do
        [ -f "$MODDIR/$f" ] && cp "$MODDIR/$f" "$DESTMOD/"
    done
fi

# Create the init script
cat > "$STAGING/init" <<'INITEOF'
#!/bin/sh
# Minimal initramfs init for sys-mode boot.
# Finds root device, mounts it, switch_root to /sbin/init (rust-init).

# Mount virtual filesystems
/bin/mount -t proc proc /proc
/bin/mount -t sysfs sysfs /sys
/bin/mount -t devtmpfs devtmpfs /dev

# Parse kernel command line
ROOT=""
ROOTFSTYPE="auto"
ROOTFLAGS="rw"
INIT="/sbin/init"

for param in $(cat /proc/cmdline); do
    case "$param" in
        root=*)      ROOT="${param#root=}" ;;
        rootfstype=*) ROOTFSTYPE="${param#rootfstype=}" ;;
        rootflags=*)  ROOTFLAGS="${param#rootflags=}" ;;
        init=*)       INIT="${param#init=}" ;;
        single|s|1)   INIT="/bin/sh" ;;
    esac
done

if [ -z "$ROOT" ]; then
    echo "ERROR: no root= parameter in kernel cmdline"
    echo "Dropping to shell..."
    exec /bin/sh
fi

# Load storage drivers
for mod in ahci sd_mod nvme virtio_blk virtio_pci mmc_block ext4 vfat; do
    /bin/modprobe "$mod" 2>/dev/null || true
done

# Wait for root device (up to 10 seconds)
TRIES=0
while [ $TRIES -lt 100 ]; do
    # Handle UUID=, LABEL=, and raw device paths
    case "$ROOT" in
        UUID=*)
            DEV=$(/bin/blkid -U "${ROOT#UUID=}" 2>/dev/null || true)
            ;;
        LABEL=*)
            DEV=$(/bin/blkid -L "${ROOT#LABEL=}" 2>/dev/null || true)
            ;;
        *)
            DEV="$ROOT"
            ;;
    esac

    if [ -n "$DEV" ] && [ -b "$DEV" ]; then
        break
    fi

    TRIES=$((TRIES + 1))
    sleep 0.1
done

if [ ! -b "$DEV" ]; then
    echo "ERROR: root device not found: $ROOT"
    echo "Available devices:"
    /bin/blkid 2>/dev/null || ls /dev/sd* /dev/nvme* /dev/vd* 2>/dev/null
    echo "Dropping to shell..."
    exec /bin/sh
fi

# fsck
if command -v fsck >/dev/null 2>&1; then
    fsck -a "$DEV" 2>/dev/null || true
fi

# Mount root
echo "Mounting $DEV on /mnt/root ($ROOTFSTYPE)..."
if [ "$ROOTFSTYPE" = "auto" ]; then
    if ! /bin/mount -o "$ROOTFLAGS" "$DEV" /mnt/root; then
        echo "ERROR: failed to mount root"
        exec /bin/sh
    fi
else
    if ! /bin/mount -t "$ROOTFSTYPE" -o "$ROOTFLAGS" "$DEV" /mnt/root; then
        echo "ERROR: failed to mount root"
        exec /bin/sh
    fi
fi

# Verify init exists on root
if [ ! -x "/mnt/root${INIT}" ]; then
    echo "WARNING: ${INIT} not found on root, trying alternatives..."
    for alt in /sbin/init /sbin/rust-init /init; do
        if [ -x "/mnt/root${alt}" ]; then
            INIT="$alt"
            break
        fi
    done
fi

# Clean up
/bin/umount /proc 2>/dev/null
/bin/umount /sys 2>/dev/null
/bin/umount /dev 2>/dev/null

# Switch root
echo "switch_root to /mnt/root, exec ${INIT}..."
exec switch_root /mnt/root "$INIT"
INITEOF

chmod 755 "$STAGING/init"

# Create initramfs
echo "Creating initramfs: $OUTPUT"
(cd "$STAGING" && find . | cpio -o -H newc --quiet 2>/dev/null) | gzip -9 > "$OUTPUT"

SIZE="$(du -sh "$OUTPUT" | cut -f1)"
echo "Done: $OUTPUT ($SIZE)"
echo ""
echo "Use in kernel cmdline: root=UUID=<uuid> or root=/dev/sdX2"

rm -rf "$STAGING"
trap - EXIT
