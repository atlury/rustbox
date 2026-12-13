#!/bin/sh
# mkimage.sh — Build bootable images from a rootfs directory.
#
# Produces three image types:
#   diskless  — FAT32-ready: kernel + initramfs (entire rootfs in cpio+gzip)
#   erofs     — FAT32-ready: kernel + tiny initramfs (rust-init only) + base.erofs
#   sys       — Tarball of rootfs for disk install
#
# Usage:
#   ./mkimage.sh initramfs     <rootfs> <output-dir>  — entire rootfs in cpio (testing)
#   ./mkimage.sh diskless      <rootfs> <output-dir>  — Alpine-compatible FAT32 layout
#   ./mkimage.sh erofs         <rootfs> <output-dir>  — immutable EROFS/squashfs + overlay
#   ./mkimage.sh sys           <rootfs> <output-dir>  — rootfs tarball for disk install
#   ./mkimage.sh genrootfs     -       <output-dir>   — build rootfs from scratch via zpk
#   ./mkimage.sh genapkovl     -       <output-dir>   — generate pre-configured apkovl
#   ./mkimage.sh netboot       <rootfs> <output-dir>  — PXE/TFTP boot tarball
#   ./mkimage.sh rpi           <rootfs> <output-dir>  — Raspberry Pi (config.txt + img.gz)
#   ./mkimage.sh uboot         <rootfs> <output-dir>  — ARM/RISC-V U-Boot tarball
#   ./mkimage.sh profile:NAME  <rootfs> <output-dir>  — predefined package set
#   ./mkimage.sh yaml          <images-dir> <out.yaml> — release metadata
#   ./mkimage.sh all           <rootfs> <output-dir>  — build all standard modes
#
# The rootfs should be a fully installed system (e.g., bootstrap-gcc chroot).
# rust-init binary is copied from ./target/release/rust-init if it exists,
# or from RUST_INIT_BIN environment variable.
#
set -eu

die() { echo "ERROR: $*" >&2; exit 1; }

# Global cleanup list for temp dirs
_CLEANUP_DIRS=""
cleanup() {
    for d in $_CLEANUP_DIRS; do
        rm -rf "$d" 2>/dev/null || true
    done
}
trap cleanup EXIT
track_tmpdir() { _CLEANUP_DIRS="$_CLEANUP_DIRS $1"; }

MODE="${1:-}"
ROOTFS="${2:-}"
OUTDIR="${3:-}"

if [ -z "$MODE" ] || [ -z "$ROOTFS" ] || [ -z "$OUTDIR" ]; then
    echo "Usage: $0 <mode> <rootfs-dir> <output-dir>"
    echo ""
    echo "Modes:"
    echo "  initramfs      Entire rootfs in cpio+gzip (testing/embedded)"
    echo "  diskless       Alpine-compatible FAT32 layout (apks + modloop + syslinux)"
    echo "  erofs          Immutable EROFS/squashfs + tmpfs overlay"
    echo "  sys            Rootfs tarball for disk install"
    echo "  genrootfs      Build rootfs from scratch via zpk (ROOTFS_PKGS=...)"
    echo "  genapkovl      Generate pre-configured apkovl (APKOVL_HOSTNAME=...)"
    echo "  netboot        Kernel + initramfs + modloop for PXE/TFTP"
    echo "  rpi            Raspberry Pi image (config.txt, FAT16 img.gz)"
    echo "  uboot          Generic ARM/RISC-V U-Boot tarball"
    echo "  profile:NAME   Predefined package set (standard, extended, virt, server)"
    echo "  yaml           Generate release metadata YAML"
    echo "  all            Build initramfs + diskless + erofs + sys + netboot"
    echo ""
    echo "Examples:"
    echo "  $0 diskless /root/bootstrap-gcc/chroot ./images"
    echo "  $0 rpi      /root/bootstrap-gcc/chroot ./images"
    echo "  $0 genrootfs . ./images   # ROOTFS_PKGS='alpine-base openssh'"
    echo "  $0 profile:virt /root/bootstrap-gcc/chroot ./images"
    echo ""
    echo "Environment:"
    echo "  RUST_INIT_BIN     path to rust-init binary (default: ./target/release/rust-init)"
    echo "  KERNEL            path to kernel image (default: auto-detect from rootfs)"
    echo "  ROOTFS_PKGS       packages for genrootfs mode (default: alpine-base)"
    echo "  APKOVL_HOSTNAME   hostname for genapkovl mode (default: agentos)"
    echo "  APKOVL_IFACE      network interface for genapkovl (default: eth0)"
    exit 1
fi

[ -d "$ROOTFS" ] || die "rootfs not found: $ROOTFS"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUST_INIT_BIN="${RUST_INIT_BIN:-${SCRIPT_DIR}/target/release/rust-init}"

# Find kernel
find_kernel() {
    if [ -n "${KERNEL:-}" ] && [ -f "$KERNEL" ]; then
        echo "$KERNEL"
        return
    fi
    for k in "$ROOTFS"/boot/vmlinuz-* "$ROOTFS"/boot/vmlinuz; do
        if [ -f "$k" ]; then
            echo "$k"
            return
        fi
    done
    die "no kernel found in $ROOTFS/boot/. Set KERNEL= env var."
}

# Check rust-init binary exists
check_rust_init() {
    if [ ! -f "$RUST_INIT_BIN" ]; then
        echo "rust-init binary not found at $RUST_INIT_BIN"
        echo "Building..."
        (cd "$SCRIPT_DIR" && cargo build --release) || die "cargo build failed"
    fi
    [ -f "$RUST_INIT_BIN" ] || die "rust-init binary not found: $RUST_INIT_BIN"
}

# ============================================================================
# Initramfs-only image: entire rootfs packed into initramfs (embedded/testing)
# Use "diskless" mode for production — this is for qemu testing and tiny systems.
# ============================================================================
build_initramfs_only() {
    echo "=== Building initramfs-only image (testing/embedded) ==="
    check_rust_init

    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/diskless"
    mkdir -p "$outdir"

    # Create a staging directory (copy rootfs structure)
    local staging
    staging="$(mktemp -d)"
    track_tmpdir "$staging"

    echo "  Staging rootfs..."
    # Use tar to preserve permissions and symlinks
    (cd "$ROOTFS" && tar cf - .) | (cd "$staging" && tar xf -)

    # Install rust-init as /init
    cp "$RUST_INIT_BIN" "$staging/init"
    chmod 755 "$staging/init"

    # Also install as /sbin/rust-init for CLI use
    mkdir -p "$staging/sbin"
    cp "$RUST_INIT_BIN" "$staging/sbin/rust-init"
    chmod 755 "$staging/sbin/rust-init"

    # Install default config if none exists
    if [ ! -f "$staging/etc/init.toml" ]; then
        mkdir -p "$staging/etc"
        cp "$SCRIPT_DIR/etc/init.toml" "$staging/etc/init.toml"
    fi

    # Create initramfs (cpio + gzip)
    echo "  Creating initramfs..."
    (cd "$staging" && find . | cpio -o -H newc --quiet 2>/dev/null) | gzip -1 > "$outdir/initramfs.img"

    # Copy kernel
    cp "$kernel" "$outdir/vmlinuz"

    local size
    size="$(du -sh "$outdir/initramfs.img" | cut -f1)"
    echo "  Done: $outdir/vmlinuz + $outdir/initramfs.img ($size)"
    echo ""
    echo "  Test with qemu:"
    echo "    qemu-system-x86_64 -m 4G -kernel $outdir/vmlinuz \\"
    echo "      -initrd $outdir/initramfs.img \\"
    echo "      -append 'console=ttyS0 noquiet' -nographic"
}

# ============================================================================
# EROFS image: compressed read-only base + tiny initramfs with rust-init
# ============================================================================
build_erofs() {
    echo "=== Building EROFS image ==="
    check_rust_init

    # Check for mkfs.erofs
    if ! command -v mkfs.erofs >/dev/null 2>&1; then
        # Fall back to squashfs
        echo "  mkfs.erofs not found, falling back to squashfs"
        build_squashfs
        return
    fi

    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/erofs"
    mkdir -p "$outdir"

    # Build the EROFS base image from rootfs
    echo "  Creating base.erofs from $ROOTFS..."
    mkfs.erofs "$outdir/base.erofs" "$ROOTFS" || die "mkfs.erofs failed"

    # Build tiny initramfs containing only rust-init + busybox (for mount)
    build_tiny_initramfs "$outdir"

    # Copy kernel
    cp "$kernel" "$outdir/vmlinuz"

    local size
    size="$(du -sh "$outdir/base.erofs" | cut -f1)"
    echo "  Done: $outdir/vmlinuz + $outdir/initramfs.img + $outdir/base.erofs ($size)"
    echo ""
    echo "  Test with qemu:"
    echo "    qemu-system-x86_64 -m 4G -kernel $outdir/vmlinuz \\"
    echo "      -initrd $outdir/initramfs.img \\"
    echo "      -drive file=$outdir/base.erofs,format=raw,if=virtio,readonly=on \\"
    echo "      -append 'console=ttyS0 noquiet boot_mode=erofs' -nographic"
}

build_squashfs() {
    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/erofs"
    mkdir -p "$outdir"

    if ! command -v mksquashfs >/dev/null 2>&1; then
        die "neither mkfs.erofs nor mksquashfs found. Install erofs-utils or squashfs-tools."
    fi

    echo "  Creating base.sqfs from $ROOTFS..."
    mksquashfs "$ROOTFS" "$outdir/base.sqfs" -comp zstd -noappend -quiet || die "mksquashfs failed"

    build_tiny_initramfs "$outdir"
    cp "$kernel" "$outdir/vmlinuz"

    local size
    size="$(du -sh "$outdir/base.sqfs" | cut -f1)"
    echo "  Done: $outdir/vmlinuz + $outdir/initramfs.img + $outdir/base.sqfs ($size)"
}

# Build a minimal initramfs for EROFS/squashfs mode — just rust-init + mount
build_tiny_initramfs() {
    local outdir="$1"
    local staging
    staging="$(mktemp -d)"
    track_tmpdir "$staging"

    mkdir -p "$staging"/{bin,sbin,dev,proc,sys,run,tmp,base,overlay,sysroot,etc,lib,media}

    # Copy rust-init
    cp "$RUST_INIT_BIN" "$staging/init"
    chmod 755 "$staging/init"
    cp "$RUST_INIT_BIN" "$staging/sbin/rust-init"
    chmod 755 "$staging/sbin/rust-init"

    # Copy busybox (needed for mount, sh, tar in the initramfs)
    for bb in "$ROOTFS/bin/busybox" "/bin/busybox"; do
        if [ -f "$bb" ]; then
            cp "$bb" "$staging/bin/busybox"
            chmod 755 "$staging/bin/busybox"
            # Create essential symlinks
            for cmd in sh mount umount tar mkdir ln cat; do
                ln -sf busybox "$staging/bin/$cmd"
            done
            break
        fi
    done

    # Default config with erofs boot mode
    cat > "$staging/etc/init.toml" <<'TOML'
[system]
hostname = "agentos"
boot_mode = "erofs"
parallel = true
TOML

    echo "  Creating tiny initramfs..."
    (cd "$staging" && find . | cpio -o -H newc --quiet 2>/dev/null) | gzip -9 > "$outdir/initramfs.img"
}
# staging cleanup handled by global trap

# ============================================================================
# Sys image: tarball for disk install
# ============================================================================
build_sys() {
    echo "=== Building sys image (rootfs tarball) ==="
    check_rust_init

    local outdir="$OUTDIR/sys"
    mkdir -p "$outdir"

    # Create staging with rust-init installed
    local staging
    staging="$(mktemp -d)"
    track_tmpdir "$staging"

    (cd "$ROOTFS" && tar cf - .) | (cd "$staging" && tar xf -)

    # Install rust-init as /sbin/init and /sbin/rust-init
    mkdir -p "$staging/sbin"
    cp "$RUST_INIT_BIN" "$staging/sbin/init"
    chmod 755 "$staging/sbin/init"
    cp "$RUST_INIT_BIN" "$staging/sbin/rust-init"
    chmod 755 "$staging/sbin/rust-init"

    if [ ! -f "$staging/etc/init.toml" ]; then
        mkdir -p "$staging/etc"
        cp "$SCRIPT_DIR/etc/init.toml" "$staging/etc/init.toml"
        # Override to sys mode
        sed -i 's/boot_mode = "auto"/boot_mode = "sys"/' "$staging/etc/init.toml"
    fi

    echo "  Creating rootfs tarball..."
    (cd "$staging" && tar czf "$outdir/rootfs.tar.gz" .)

    local size
    size="$(du -sh "$outdir/rootfs.tar.gz" | cut -f1)"
    echo "  Done: $outdir/rootfs.tar.gz ($size)"
    echo ""
    echo "  Install to disk:"
    echo "    mkfs.ext4 /dev/sdX2"
    echo "    mount /dev/sdX2 /mnt"
    echo "    tar xzf $outdir/rootfs.tar.gz -C /mnt"
    echo "    # Install bootloader (grub-install, extlinux, etc.)"
}

# ============================================================================
# Alpine-compatible FAT32 layout: kernel + initramfs + modloop + apks + apkovl
# This is the classic Alpine diskless boot: FAT32 media → apkovl → apk cache
# ============================================================================
build_diskless() {
    echo "=== Building Alpine-compatible FAT32 layout ==="
    check_rust_init

    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/alpine"
    mkdir -p "$outdir/boot" "$outdir/apks"

    local arch
    arch="$(uname -m)"

    # ── 1. Build initramfs (small: just rust-init + busybox + essential tools) ──
    echo "  Building initramfs..."
    local initramfs_staging
    initramfs_staging="$(mktemp -d)"
    track_tmpdir "$initramfs_staging"

    mkdir -p "$initramfs_staging"/{bin,sbin,dev,proc,sys,run,tmp,media,etc,lib,sysroot}

    # rust-init as /init
    cp "$RUST_INIT_BIN" "$initramfs_staging/init"
    chmod 755 "$initramfs_staging/init"
    cp "$RUST_INIT_BIN" "$initramfs_staging/sbin/rust-init"
    chmod 755 "$initramfs_staging/sbin/rust-init"

    # busybox for mount, tar, sh, etc.
    for bb in "$ROOTFS/bin/busybox" "/bin/busybox"; do
        if [ -f "$bb" ]; then
            cp "$bb" "$initramfs_staging/bin/busybox"
            chmod 755 "$initramfs_staging/bin/busybox"
            for cmd in sh mount umount tar mkdir ln cat mdev modprobe \
                       ip udhcpc syslogd klogd getty hwclock sysctl \
                       blkid losetup switch_root; do
                ln -sf busybox "$initramfs_staging/bin/$cmd"
            done
            break
        fi
    done

    # Default config for diskless boot
    cat > "$initramfs_staging/etc/init.toml" <<'TOML'
[system]
hostname = "agentos"
boot_mode = "diskless"
parallel = true

[commit]
include = ["/etc", "/root"]
exclude = ["/etc/init.d"]
media = ""
backup_limit = 3
TOML

    (cd "$initramfs_staging" && find . | cpio -o -H newc --quiet 2>/dev/null) | gzip -9 > "$outdir/boot/initramfs-lts"

    # ── 2. Copy kernel ──
    cp "$kernel" "$outdir/boot/vmlinuz-lts"

    # ── 3. Build modloop (squashfs of kernel modules + firmware) ──
    echo "  Building modloop..."
    local kver=""
    for d in "$ROOTFS"/lib/modules/*/; do
        if [ -d "$d" ]; then
            kver="$(basename "$d")"
            break
        fi
    done

    if [ -n "$kver" ] && command -v mksquashfs >/dev/null 2>&1; then
        local modloop_staging
        modloop_staging="$(mktemp -d)"
        track_tmpdir "$modloop_staging"
        mkdir -p "$modloop_staging/modules"

        # Copy kernel modules
        if [ -d "$ROOTFS/lib/modules/$kver" ]; then
            cp -a "$ROOTFS/lib/modules/$kver" "$modloop_staging/modules/"
        fi
        # Copy firmware
        if [ -d "$ROOTFS/lib/firmware" ]; then
            cp -a "$ROOTFS/lib/firmware" "$modloop_staging/modules/firmware"
        fi

        mksquashfs "$modloop_staging" "$outdir/boot/modloop-lts" \
            -comp zstd -noappend -quiet 2>/dev/null || \
        mksquashfs "$modloop_staging" "$outdir/boot/modloop-lts" \
            -comp gzip -noappend -quiet 2>/dev/null || \
        echo "  WARNING: mksquashfs failed, skipping modloop"
    else
        echo "  WARNING: mksquashfs not found or no modules, skipping modloop"
    fi

    # ── 4. Cache .apk packages for boot-time install ──
    echo "  Caching packages..."
    mkdir -p "$outdir/apks/$arch"

    # Copy all .apk files from the rootfs package cache
    for cache_dir in "$ROOTFS/etc/apk/cache" "$ROOTFS/var/cache/apk"; do
        if [ -d "$cache_dir" ]; then
            cp "$cache_dir"/*.apk "$outdir/apks/$arch/" 2>/dev/null || true
        fi
    done

    # If zpk is available, use it to list and cache installed packages
    if [ -d "$ROOTFS/var/lib/zpk/packages" ]; then
        for pkg_dir in "$ROOTFS/var/lib/zpk/packages"/*/; do
            for apk_file in "$pkg_dir"*.apk; do
                [ -f "$apk_file" ] && cp "$apk_file" "$outdir/apks/$arch/" 2>/dev/null || true
            done
        done
    fi

    # Create .boot_repository marker (tells rust-init to use local apk cache at boot)
    touch "$outdir/.boot_repository"

    # Create APKINDEX placeholder
    touch "$outdir/apks/$arch/APKINDEX.tar.gz" 2>/dev/null || true

    # ── 5. Set up syslinux boot configuration ──
    echo "  Creating syslinux config..."
    mkdir -p "$outdir/boot/syslinux"

    cat > "$outdir/boot/syslinux/syslinux.cfg" <<SYSLINUX
PROMPT 0
TIMEOUT 30
DEFAULT lts

LABEL lts
  KERNEL /boot/vmlinuz-lts
  INITRD /boot/initramfs-lts
  APPEND modules=loop,squashfs,sd-mod,usb-storage noquiet console=tty0 console=ttyS0,115200

LABEL lts-single
  KERNEL /boot/vmlinuz-lts
  INITRD /boot/initramfs-lts
  APPEND modules=loop,squashfs,sd-mod,usb-storage single console=ttyS0,115200
SYSLINUX

    # Copy syslinux binaries if available
    for syslinux_dir in /usr/share/syslinux /usr/lib/syslinux/bios "$ROOTFS/usr/share/syslinux"; do
        if [ -d "$syslinux_dir" ]; then
            cp "$syslinux_dir"/*.c32 "$outdir/boot/syslinux/" 2>/dev/null || true
            cp "$syslinux_dir"/mbr.bin "$outdir/boot/syslinux/" 2>/dev/null || true
            break
        fi
    done

    # ── 6. Summary ──
    local total_size
    total_size="$(du -sh "$outdir" | cut -f1)"
    echo ""
    echo "  Alpine-compatible FAT32 layout: $outdir/ ($total_size)"
    echo "  Contents:"
    echo "    boot/vmlinuz-lts       — kernel"
    echo "    boot/initramfs-lts     — initramfs (rust-init + busybox)"
    echo "    boot/modloop-lts       — kernel modules (squashfs)"
    echo "    boot/syslinux/         — bootloader config"
    echo "    apks/$arch/            — cached packages"
    echo "    .boot_repository       — local cache marker"
    echo ""
    echo "  To create bootable USB:"
    echo "    mkfs.vfat /dev/sdX1"
    echo "    mount /dev/sdX1 /mnt"
    echo "    cp -r $outdir/* /mnt/"
    echo "    syslinux --install /dev/sdX1"
    echo "    dd if=/mnt/boot/syslinux/mbr.bin of=/dev/sdX bs=440 count=1"
    echo "    umount /mnt"
    echo ""
    echo "  Test with qemu:"
    echo "    qemu-system-x86_64 -m 4G -kernel $outdir/boot/vmlinuz-lts \\"
    echo "      -initrd $outdir/boot/initramfs-lts \\"
    echo "      -append 'modules=loop,squashfs console=ttyS0 noquiet' -nographic"
}

# ============================================================================
# genrootfs — Build a rootfs from scratch using zpk (equivalent of genrootfs.sh)
# No pre-existing rootfs needed — creates one from package repositories.
# ============================================================================
build_genrootfs() {
    echo "=== Building rootfs from packages ==="

    local zpk_bin=""
    for z in /usr/bin/zpk "$ROOTFS/usr/bin/zpk" "$SCRIPT_DIR/../zpk-rs/target/release/zpk"; do
        if [ -f "$z" ]; then
            zpk_bin="$z"
            break
        fi
    done
    [ -n "$zpk_bin" ] || die "zpk not found. Build zpk-rs first."

    local outdir="$OUTDIR/genrootfs"
    mkdir -p "$outdir"

    local staging
    staging="$(mktemp -d)"
    track_tmpdir "$staging"

    # Packages to install (override with ROOTFS_PKGS env)
    local pkgs="${ROOTFS_PKGS:-alpine-base}"

    echo "  Initializing rootfs with zpk..."
    echo "  Packages: $pkgs"

    # Initialize package database and install base packages
    # shellcheck disable=SC2086
    "$zpk_bin" -p "$staging" add --initdb $pkgs || die "zpk add failed"

    # Install rust-init
    check_rust_init
    mkdir -p "$staging/sbin"
    cp "$RUST_INIT_BIN" "$staging/sbin/init"
    chmod 755 "$staging/sbin/init"
    cp "$RUST_INIT_BIN" "$staging/sbin/rust-init"
    chmod 755 "$staging/sbin/rust-init"

    # Set up busybox symlinks if busybox exists
    if [ -f "$staging/bin/busybox" ]; then
        for link in $("$staging/bin/busybox" --list-full 2>/dev/null || true); do
            local dir
            dir="$(dirname "$staging/$link")"
            mkdir -p "$dir"
            [ -e "$staging/$link" ] || ln -s /bin/busybox "$staging/$link"
        done
    fi

    # Default config
    if [ ! -f "$staging/etc/init.toml" ]; then
        mkdir -p "$staging/etc"
        cp "$SCRIPT_DIR/etc/init.toml" "$staging/etc/init.toml"
    fi

    # Disable root password (allow login without password for first-boot setup)
    if [ -f "$staging/etc/shadow" ]; then
        sed -i 's/^root::/root:*:/' "$staging/etc/shadow"
    fi

    # Pack
    echo "  Creating rootfs tarball..."
    tar --numeric-owner -C "$staging" -czf "$outdir/rootfs.tar.gz" .

    local size
    size="$(du -sh "$outdir/rootfs.tar.gz" | cut -f1)"
    echo "  Done: $outdir/rootfs.tar.gz ($size)"
    echo ""
    echo "  Use as rootfs for other modes:"
    echo "    mkdir /tmp/rootfs && tar xzf $outdir/rootfs.tar.gz -C /tmp/rootfs"
    echo "    $0 diskless /tmp/rootfs ./images"
}

# ============================================================================
# genapkovl — Generate a pre-configured apkovl (equivalent of genapkovl-dhcp.sh)
# Creates a <hostname>.apkovl.tar.gz with networking, services, and init.toml.
# ============================================================================
build_genapkovl() {
    echo "=== Generating apkovl ==="

    local hostname="${APKOVL_HOSTNAME:-agentos}"
    local iface="${APKOVL_IFACE:-eth0}"
    local outdir="$OUTDIR"
    mkdir -p "$outdir"

    local staging
    staging="$(mktemp -d)"
    track_tmpdir "$staging"

    # /etc/hostname
    mkdir -p "$staging/etc"
    echo "$hostname" > "$staging/etc/hostname"

    # /etc/hosts
    cat > "$staging/etc/hosts" <<HOSTS
127.0.0.1	localhost
::1		localhost
127.0.1.1	$hostname
HOSTS

    # /etc/network/interfaces
    mkdir -p "$staging/etc/network"
    cat > "$staging/etc/network/interfaces" <<IFACES
auto lo
iface lo inet loopback

auto $iface
iface $iface inet dhcp
IFACES

    # /etc/init.toml — rust-init services (replaces OpenRC runlevels)
    cat > "$staging/etc/init.toml" <<'TOML'
[system]
hostname = "agentos"
boot_mode = "auto"
parallel = true
auto_reload = false

[commit]
include = ["/etc", "/root"]
exclude = ["/etc/init.d"]
media = ""
backup_limit = 3

[logging]
target = "kmsg"
directory = "/var/log"

[[service]]
name = "mdev"
runlevel = "sysinit"
exec = "/sbin/mdev -s"
oneshot = true

[[service]]
name = "mdev-hotplug"
runlevel = "sysinit"
exec = "/bin/sh -c 'echo /sbin/mdev > /proc/sys/kernel/hotplug'"
oneshot = true

[[service]]
name = "sysctl"
runlevel = "sysinit"
exec = "/sbin/sysctl --system"
oneshot = true

[[service]]
name = "hwclock"
runlevel = "sysinit"
exec = "/sbin/hwclock -s"
oneshot = true

[[service]]
name = "loopback"
runlevel = "boot"
exec = "/sbin/ip link set lo up"
oneshot = true

[[service]]
name = "syslogd"
runlevel = "boot"
exec = "/sbin/syslogd -n"
restart = "always"

[[service]]
name = "klogd"
runlevel = "boot"
exec = "/sbin/klogd -n"
restart = "always"
depends = ["syslogd"]

[[service]]
name = "network"
runlevel = "boot"
exec = "/sbin/udhcpc -i eth0 -s /usr/share/udhcpc/default.script -q -b"
oneshot = true
depends = ["loopback"]

[[service]]
name = "sshd"
runlevel = "default"
exec = "/usr/sbin/sshd -D"
restart = "on-failure"
condition = "pid/syslogd"

[[service]]
name = "getty-tty1"
runlevel = "default"
exec = "/sbin/getty 38400 tty1"
restart = "always"

[[service]]
name = "getty-tty2"
runlevel = "default"
exec = "/sbin/getty 38400 tty2"
restart = "always"
TOML

    # Fix hostname in init.toml
    sed -i "s/hostname = \"agentos\"/hostname = \"$hostname\"/" "$staging/etc/init.toml"

    # /etc/apk/world — packages that should be installed
    mkdir -p "$staging/etc/apk"
    cat > "$staging/etc/apk/world" <<WORLD
alpine-base
WORLD

    # Pack as apkovl
    tar -c -C "$staging" etc | gzip -9n > "$outdir/$hostname.apkovl.tar.gz"

    local size
    size="$(du -sh "$outdir/$hostname.apkovl.tar.gz" | cut -f1)"
    echo "  Done: $outdir/$hostname.apkovl.tar.gz ($size)"
    echo ""
    echo "  Copy to FAT32 boot media alongside kernel/initramfs."
    echo "  Customize: APKOVL_HOSTNAME=myhost APKOVL_IFACE=wlan0 $0 genapkovl ..."
}

# ============================================================================
# netboot — Kernel + initramfs + modloop tarball for PXE/TFTP boot
# (equivalent of mkimg.netboot.sh)
# ============================================================================
build_netboot() {
    echo "=== Building netboot image ==="
    check_rust_init

    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/netboot"
    mkdir -p "$outdir/boot"

    # Copy kernel
    cp "$kernel" "$outdir/boot/vmlinuz"

    # Build initramfs (small: rust-init + busybox)
    build_tiny_initramfs "$outdir"
    mv "$outdir/initramfs.img" "$outdir/boot/initramfs" 2>/dev/null || true

    # Build modloop
    local kver=""
    for d in "$ROOTFS"/lib/modules/*/; do
        [ -d "$d" ] && kver="$(basename "$d")" && break
    done

    if [ -n "$kver" ] && command -v mksquashfs >/dev/null 2>&1; then
        echo "  Building modloop..."
        local modloop_staging
        modloop_staging="$(mktemp -d)"
        track_tmpdir "$modloop_staging"
        mkdir -p "$modloop_staging/modules"
        [ -d "$ROOTFS/lib/modules/$kver" ] && cp -a "$ROOTFS/lib/modules/$kver" "$modloop_staging/modules/"
        [ -d "$ROOTFS/lib/firmware" ] && cp -a "$ROOTFS/lib/firmware" "$modloop_staging/modules/firmware"
        mksquashfs "$modloop_staging" "$outdir/boot/modloop" -comp zstd -noappend -quiet 2>/dev/null || \
        mksquashfs "$modloop_staging" "$outdir/boot/modloop" -comp gzip -noappend -quiet 2>/dev/null || true
    fi

    # Pack as tarball for TFTP/HTTP serving
    echo "  Creating netboot tarball..."
    tar -C "$outdir" -czf "$OUTDIR/netboot.tar.gz" boot/

    # Also leave unpacked for direct TFTP use
    chmod -R a+r "$outdir/boot/"

    local size
    size="$(du -sh "$OUTDIR/netboot.tar.gz" | cut -f1)"
    echo "  Done: $OUTDIR/netboot.tar.gz ($size)"
    echo "  Unpacked: $outdir/boot/"
    echo ""
    echo "  PXE boot config (pxelinux):"
    echo "    KERNEL boot/vmlinuz"
    echo "    INITRD boot/initramfs"
    echo "    APPEND modules=loop,squashfs,sd-mod ip=dhcp modloop=http://server/boot/modloop"
}

# ============================================================================
# rpi — Raspberry Pi image (config.txt, cmdline.txt, FAT16 disk image)
# (equivalent of mkimg.arm.sh: profile_rpi + create_image_imggz)
# ============================================================================
build_rpi() {
    echo "=== Building Raspberry Pi image ==="
    check_rust_init

    local outdir="$OUTDIR/rpi"
    mkdir -p "$outdir/boot"

    local arch
    arch="$(uname -m)"
    local arm_64bit=0
    local kernel_name="vmlinuz-rpi"
    case "$arch" in
        aarch64) arm_64bit=1 ;;
    esac

    # Find kernel
    local kernel=""
    for k in "$ROOTFS"/boot/vmlinuz-rpi* "$ROOTFS"/boot/vmlinuz-*; do
        [ -f "$k" ] && kernel="$k" && break
    done
    [ -n "$kernel" ] || die "no kernel found for Raspberry Pi"
    cp "$kernel" "$outdir/boot/$(basename "$kernel")"
    kernel_name="boot/$(basename "$kernel")"

    # Build initramfs
    build_tiny_initramfs "$outdir"
    local initramfs_name="boot/initramfs-rpi"
    mv "$outdir/initramfs.img" "$outdir/$initramfs_name" 2>/dev/null || true

    # Build modloop
    local kver=""
    for d in "$ROOTFS"/lib/modules/*/; do
        [ -d "$d" ] && kver="$(basename "$d")" && break
    done
    if [ -n "$kver" ] && command -v mksquashfs >/dev/null 2>&1; then
        echo "  Building modloop..."
        local ms
        ms="$(mktemp -d)"
        track_tmpdir "$ms"
        mkdir -p "$ms/modules"
        [ -d "$ROOTFS/lib/modules/$kver" ] && cp -a "$ROOTFS/lib/modules/$kver" "$ms/modules/"
        [ -d "$ROOTFS/lib/firmware" ] && cp -a "$ROOTFS/lib/firmware" "$ms/modules/firmware"
        mksquashfs "$ms" "$outdir/boot/modloop-rpi" -comp zstd -noappend -quiet 2>/dev/null || \
        mksquashfs "$ms" "$outdir/boot/modloop-rpi" -comp gzip -noappend -quiet 2>/dev/null || true
    fi

    # Cache packages
    mkdir -p "$outdir/apks/$arch"
    for cache_dir in "$ROOTFS/etc/apk/cache" "$ROOTFS/var/cache/apk"; do
        [ -d "$cache_dir" ] && cp "$cache_dir"/*.apk "$outdir/apks/$arch/" 2>/dev/null || true
    done
    touch "$outdir/.boot_repository"

    # Raspberry Pi boot blobs (if available in rootfs)
    for blob_pkg in "$ROOTFS"/boot/bootcode.bin "$ROOTFS"/boot/start*.elf "$ROOTFS"/boot/fixup*.dat; do
        [ -f "$blob_pkg" ] && cp "$blob_pkg" "$outdir/" 2>/dev/null || true
    done

    # Generate config.txt
    cat > "$outdir/config.txt" <<RPICFG
# Generated by mkimage.sh — edit usercfg.txt for customizations
# https://www.raspberrypi.com/documentation/computers/config_txt.html
disable_splash=1
boot_delay=0
gpu_mem=256
gpu_mem_256=64

[pi0]
kernel=$kernel_name
initramfs $initramfs_name

[pi1]
kernel=$kernel_name
initramfs $initramfs_name

[pi2]
kernel=$kernel_name
initramfs $initramfs_name

[pi3]
kernel=$kernel_name
initramfs $initramfs_name

[pi3+]
kernel=$kernel_name
initramfs $initramfs_name

[pi4]
kernel=$kernel_name
initramfs $initramfs_name

[pi5]
kernel=$kernel_name
initramfs $initramfs_name

[all]
arm_64bit=$arm_64bit
include usercfg.txt
RPICFG

    # Generate cmdline.txt
    echo "modules=loop,squashfs,sd-mod,usb-storage noquiet console=tty1" > "$outdir/cmdline.txt"

    # Create .alpine-release marker
    echo "agentos $(date -u +%Y%m%d)" > "$outdir/.alpine-release"

    # Pack as tarball (standard rpi format — extract to FAT32)
    echo "  Creating RPi tarball..."
    tar -C "$outdir" -czf "$OUTDIR/rpi.tar.gz" .

    # Also create raw disk image (FAT16, like Alpine's rpiimg profile)
    if command -v sfdisk >/dev/null 2>&1 && command -v mkfs.vfat >/dev/null 2>&1; then
        echo "  Creating RPi disk image..."
        local img_size_mb
        img_size_mb=$(( $(du -sk "$outdir" | cut -f1) / 1024 + 64 ))
        [ "$img_size_mb" -lt 129 ] && img_size_mb=129  # minimum FAT16 size for 4k clusters

        local imgfile="$OUTDIR/rpi.img"
        dd if=/dev/zero of="$imgfile" bs=1M count=$((img_size_mb + 1)) 2>/dev/null
        echo 'start=2048, type=6, bootable' | sfdisk --quiet "$imgfile" 2>/dev/null || true
        mkfs.vfat -n PIBOOT -F 16 --offset 2048 "$imgfile" 2>/dev/null || true

        if command -v mcopy >/dev/null 2>&1; then
            mcopy -s -i "$imgfile"@@2048s "$outdir"/* "$outdir"/.alpine-release "$outdir"/.boot_repository :: 2>/dev/null || true
            echo "  Compressing disk image..."
            gzip -f -9 "$imgfile"
            echo "  Done: $OUTDIR/rpi.img.gz"
        else
            echo "  WARNING: mcopy not found, skipping rpi.img.gz (install mtools)"
            rm -f "$imgfile"
        fi
    fi

    local size
    size="$(du -sh "$OUTDIR/rpi.tar.gz" | cut -f1)"
    echo "  Done: $OUTDIR/rpi.tar.gz ($size)"
    echo ""
    echo "  Install to SD card:"
    echo "    mkfs.vfat /dev/mmcblk0p1"
    echo "    mount /dev/mmcblk0p1 /mnt"
    echo "    tar xzf $OUTDIR/rpi.tar.gz -C /mnt"
    echo "    umount /mnt"
}

# ============================================================================
# uboot — Generic ARM/RISC-V U-Boot tarball
# (equivalent of mkimg.uboot.sh)
# ============================================================================
build_uboot() {
    echo "=== Building U-Boot image ==="
    check_rust_init

    local kernel
    kernel="$(find_kernel)"
    local outdir="$OUTDIR/uboot"
    mkdir -p "$outdir/boot"

    # Copy kernel
    cp "$kernel" "$outdir/boot/vmlinuz"

    # Build initramfs
    build_tiny_initramfs "$outdir"
    mv "$outdir/initramfs.img" "$outdir/boot/initramfs" 2>/dev/null || true

    # Build modloop
    local kver=""
    for d in "$ROOTFS"/lib/modules/*/; do
        [ -d "$d" ] && kver="$(basename "$d")" && break
    done
    if [ -n "$kver" ] && command -v mksquashfs >/dev/null 2>&1; then
        echo "  Building modloop..."
        local ms
        ms="$(mktemp -d)"
        track_tmpdir "$ms"
        mkdir -p "$ms/modules"
        [ -d "$ROOTFS/lib/modules/$kver" ] && cp -a "$ROOTFS/lib/modules/$kver" "$ms/modules/"
        [ -d "$ROOTFS/lib/firmware" ] && cp -a "$ROOTFS/lib/firmware" "$ms/modules/firmware"
        mksquashfs "$ms" "$outdir/boot/modloop" -comp zstd -noappend -quiet 2>/dev/null || true
    fi

    # Copy DTBs (device tree blobs) for ARM boards
    if [ -d "$ROOTFS/boot/dtbs" ]; then
        echo "  Copying DTBs..."
        cp -a "$ROOTFS/boot/dtbs" "$outdir/boot/dtbs"
    elif [ -d "$ROOTFS/usr/lib/linux-image-"*/dtbs ] 2>/dev/null; then
        for dtb_dir in "$ROOTFS"/usr/lib/linux-image-*/dtbs; do
            cp -a "$dtb_dir" "$outdir/boot/dtbs"
            break
        done
    fi

    # Copy U-Boot binaries if available
    if [ -d "$ROOTFS/usr/share/u-boot" ]; then
        echo "  Copying U-Boot binaries..."
        mkdir -p "$outdir/u-boot"
        cp -a "$ROOTFS/usr/share/u-boot"/* "$outdir/u-boot/" 2>/dev/null || true
    fi

    # Cache packages
    local arch
    arch="$(uname -m)"
    mkdir -p "$outdir/apks/$arch"
    for cache_dir in "$ROOTFS/etc/apk/cache" "$ROOTFS/var/cache/apk"; do
        [ -d "$cache_dir" ] && cp "$cache_dir"/*.apk "$outdir/apks/$arch/" 2>/dev/null || true
    done
    touch "$outdir/.boot_repository"

    # extlinux.conf for U-Boot
    mkdir -p "$outdir/extlinux"
    cat > "$outdir/extlinux/extlinux.conf" <<UBOOT
PROMPT 0
TIMEOUT 30
DEFAULT agentos

LABEL agentos
  KERNEL /boot/vmlinuz
  INITRD /boot/initramfs
  FDTDIR /boot/dtbs
  APPEND modules=loop,squashfs,sd-mod,usb-storage noquiet console=ttyS0,115200
UBOOT

    # Pack
    echo "  Creating U-Boot tarball..."
    tar -C "$outdir" -czf "$OUTDIR/uboot.tar.gz" .

    echo "  Done: $OUTDIR/uboot.tar.gz"
    echo ""
    echo "  Install: extract to FAT32/ext4 partition on SD/eMMC"
    echo "  U-Boot will read extlinux/extlinux.conf automatically"
}

# ============================================================================
# Profiles — predefined package/feature sets (equivalent of mkimg.standard.sh)
# Usage: ./mkimage.sh profile:<name> <rootfs> <output-dir>
# ============================================================================
build_profile() {
    local profile="${MODE#profile:}"

    case "$profile" in
        standard)
            echo "=== Profile: Standard ==="
            echo "  Alpine as it was intended. Just enough to get you started."
            PROFILE_PKGS="alpine-base openssh dhcpcd doas chrony kbd-bkeymaps openntpd iw wpa_supplicant"
            PROFILE_CMDLINE="modules=loop,squashfs,sd-mod,usb-storage quiet"
            ;;
        extended)
            echo "=== Profile: Extended ==="
            echo "  Most commonly used packages included. Suitable for routers and servers."
            PROFILE_PKGS="alpine-base openssh dhcpcd doas chrony ethtool logrotate lsof nano pciutils tmux vim curl e2fsprogs sfdisk lvm2 mdadm cryptsetup nftables iproute2 tcpdump socat"
            PROFILE_CMDLINE="modules=loop,squashfs,sd-mod,usb-storage quiet"
            ;;
        virt)
            echo "=== Profile: Virtual ==="
            echo "  Slimmed down for virtual machines."
            PROFILE_PKGS="alpine-base openssh dhcpcd chrony"
            PROFILE_CMDLINE="modules=loop,squashfs,sd-mod,usb-storage quiet console=ttyS0,115200"
            ;;
        server)
            echo "=== Profile: Server (AI/HPC) ==="
            echo "  Optimized for inference servers with GPU compute."
            PROFILE_PKGS="alpine-base openssh dhcpcd chrony doas iproute2 pciutils ethtool"
            PROFILE_CMDLINE="modules=loop,squashfs,sd-mod,usb-storage,nvme quiet"
            ;;
        *)
            die "unknown profile: $profile (use: standard, extended, virt, server)"
            ;;
    esac

    echo "  Packages: $PROFILE_PKGS"
    echo ""

    # Export for sub-modes to use
    export PROFILE_PKGS PROFILE_CMDLINE

    # Build diskless with profile settings
    build_diskless
}

# ============================================================================
# yaml — Generate release metadata (equivalent of mkimage-yaml.sh)
# Usage: ./mkimage.sh yaml <images-dir> <output.yaml>
# ============================================================================
build_yaml() {
    echo "---" > "$OUTDIR"

    local arch
    arch="$(uname -m)"
    local release
    release="$(date -u +%Y%m%d)"

    for image in "$ROOTFS"/*; do
        [ -f "$image" ] || continue
        local file
        file="$(basename "$image")"
        local size
        size="$(stat -c "%s" "$image" 2>/dev/null || stat -f "%z" "$image" 2>/dev/null || echo 0)"
        local date_str
        date_str="$(date -u +%Y-%m-%d)"
        local sha256
        sha256="$(sha256sum "$image" 2>/dev/null | cut -d' ' -f1 || echo unknown)"
        local sha512
        sha512="$(sha512sum "$image" 2>/dev/null | cut -d' ' -f1 || echo unknown)"

        cat >> "$OUTDIR" <<YAML
-
  title: "AgentOS"
  branch: edge
  arch: $arch
  version: $release
  file: $file
  date: $date_str
  size: $size
  sha256: $sha256
  sha512: $sha512
YAML
    done

    echo "  Done: $OUTDIR"
}

# ============================================================================
# Main dispatch
# ============================================================================
mkdir -p "$OUTDIR"

case "$MODE" in
    initramfs)   build_initramfs_only ;;
    diskless)    build_diskless ;;
    erofs)       build_erofs ;;
    sys)         build_sys ;;
    genrootfs)   build_genrootfs ;;
    genapkovl)   build_genapkovl ;;
    netboot)     build_netboot ;;
    rpi)         build_rpi ;;
    uboot)       build_uboot ;;
    profile:*)   build_profile ;;
    yaml)        build_yaml ;;
    all)
        build_initramfs_only
        echo ""
        build_diskless
        echo ""
        build_erofs
        echo ""
        build_sys
        echo ""
        build_netboot
        ;;
    *) die "unknown mode: $MODE

Modes:
  initramfs    — entire rootfs in cpio (testing/embedded)
  diskless     — Alpine-compatible FAT32 layout (apks + modloop + apkovl)
  erofs        — immutable EROFS/squashfs + overlay
  sys          — rootfs tarball for disk install
  genrootfs    — build rootfs from scratch via zpk (no existing rootfs needed)
  genapkovl    — generate pre-configured apkovl tar.gz
  netboot      — kernel + initramfs + modloop for PXE/TFTP
  rpi          — Raspberry Pi image (config.txt, cmdline.txt, FAT16 img.gz)
  uboot        — Generic ARM/RISC-V U-Boot tarball
  profile:NAME — build with predefined package set (standard, extended, virt, server)
  yaml         — generate release metadata YAML
  all          — build initramfs + diskless + erofs + sys + netboot" ;;
esac
