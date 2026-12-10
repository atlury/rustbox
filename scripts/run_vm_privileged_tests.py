#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable Linux x86_64 QEMU VM harness for GUARDED root/kernel/storage/namespace applets.

Boots an ephemeral Linux kernel (Alpine x86_64 linux-virt) with a pure-Rustbox
initramfs (where the freestanding static 278-applet rustbox ELF is PID 1 /init,
/bin/sh, and every userland command in /bin and /sbin; plus a tiny 20-line
/usr/libexec/vm-insmod bringup helper to load virtio_blk/loop/ext4 drivers),
attaches scratch virtio-blk disks, executes 16 privileged kernel/storage/swap/
mount/namespace test suites as real root, records evidence/vm-privileged-tests.json,
and powers off cleanly.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOP_LIB = ROOT / "src" / "generated_applets.rs"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "generated_registry.rs"
ELF_PATH = ROOT / "work" / "tmp" / "candidate-elf" / "rustbox"
CACHE_DIR = ROOT / "work" / "vm" / "cache"
RUN_DIR = ROOT / "work" / "vm" / "run"
EVIDENCE_OUT = ROOT / "evidence" / "vm-privileged-tests.json"
DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"

ALPINE_INDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/"
DEFAULT_LINUX_VIRT_APK = "linux-virt-6.12.120-r0.apk"

VM_INSMOD_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        int fd = open(argv[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            perror(argv[i]);
            return 1;
        }
        long rc = syscall(SYS_finit_module, fd, "", 0);
        int err = errno;
        close(fd);
        if (rc != 0 && err != EEXIST) {
            errno = err;
            perror(argv[i]);
            return 1;
        }
    }
    return 0;
}
'''

VM_MODULES = (
    "kernel/drivers/block/virtio_blk.ko.gz",
    "kernel/drivers/block/loop.ko.gz",
    "kernel/crypto/crc32c_generic.ko.gz",
    "kernel/lib/crc16.ko.gz",
    "kernel/fs/mbcache.ko.gz",
    "kernel/fs/jbd2/jbd2.ko.gz",
    "kernel/fs/ext4/ext4.ko.gz",
)


def shipped_applets() -> set[str]:
    names: set[str] = set()
    if TOP_LIB.exists():
        names.update(re.findall(r'native_applet!\("([^"]+)"\)', TOP_LIB.read_text(encoding="utf-8")))
    if APPLETS_LIB.exists():
        txt = APPLETS_LIB.read_text(encoding="utf-8")
        names.update(re.findall(r'NativeApplet\s*\{\s*name:\s*"([^"]+)"', txt))
        names.update(re.findall(r'native!\(\s*"([^"]+)"', txt))
    return names


def resolve_linux_virt_url() -> tuple[str, str]:
    try:
        with urllib.request.urlopen(ALPINE_INDEX_URL, timeout=12) as resp:
            html = resp.read().decode("utf-8", "ignore")
        m = re.findall(r'linux-virt-[0-9][0-9A-Za-z._-]*\.apk', html)
        if m:
            apk = m[0]
            return apk, ALPINE_INDEX_URL + apk
    except Exception:
        pass
    return DEFAULT_LINUX_VIRT_APK, ALPINE_INDEX_URL + DEFAULT_LINUX_VIRT_APK


def ensure_kernel_and_modules() -> tuple[Path, Path, str]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    kernel_path = CACHE_DIR / "vmlinuz-virt"
    mods_root = CACHE_DIR / "lib_modules"
    meta_path = CACHE_DIR / "kernel-meta.json"

    if kernel_path.is_file() and mods_root.is_dir() and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        kver = meta.get("kver", "")
        if kver and (mods_root / kver / "modules.dep").is_file():
            return kernel_path, mods_root, kver

    apk_name, url = resolve_linux_virt_url()
    apk_path = CACHE_DIR / apk_name
    if not apk_path.is_file():
        print(f"Downloading {url} ...", flush=True)
        with urllib.request.urlopen(url, timeout=60) as resp:
            apk_path.write_bytes(resp.read())

    if mods_root.exists():
        shutil.rmtree(mods_root)
    mods_root.mkdir(parents=True, exist_ok=True)

    kver = ""
    with tarfile.open(apk_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            name = member.name.lstrip("./")
            if name == "boot/vmlinuz-virt" and member.isfile():
                src = tf.extractfile(member)
                assert src is not None
                kernel_path.write_bytes(src.read())
            elif name.startswith("lib/modules/"):
                rel = name[len("lib/modules/"):]
                if not rel:
                    continue
                kver_part = rel.split("/", 1)[0]
                if kver_part and not kver:
                    kver = kver_part
                dst = mods_root / rel
                if member.isdir():
                    dst.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(member)
                    assert src is not None
                    dst.write_bytes(src.read())
                elif member.issym():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if dst.exists() or dst.is_symlink():
                        dst.unlink()
                    os.symlink(member.linkname, dst)

    if not kernel_path.is_file() or not kver:
        raise RuntimeError(f"Failed to extract vmlinuz-virt / modules from {apk_path}")

    meta_path.write_text(json.dumps({"apk": apk_name, "kver": kver}, indent=2) + "\n", encoding="utf-8")
    return kernel_path, mods_root, kver


def ensure_vm_bringup_assets() -> tuple[bytes, bytes, bytes]:
    """Build/cache tiny static vm-insmod helper and clean ext4 scratch templates."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    insmod_path = CACHE_DIR / "vm-insmod"
    ext4_vdc_gz = CACHE_DIR / "ext4-64m.img.gz"
    ext4_loop_gz = CACHE_DIR / "ext4-16m.img.gz"

    if not insmod_path.is_file():
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "-i", "--platform", "linux/amd64",
                DOCKER_IMAGE, "sh", "-c",
                "cat > /tmp/vm-insmod.c && gcc -static -Os -s -o /tmp/vm-insmod /tmp/vm-insmod.c && cat /tmp/vm-insmod",
            ],
            input=VM_INSMOD_C.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(f"Failed to build vm-insmod: {proc.stderr.decode('utf-8', 'replace')}")
        insmod_path.write_bytes(proc.stdout)

    if not ext4_vdc_gz.is_file():
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/amd64",
                DOCKER_IMAGE, "sh", "-c",
                "truncate -s 64M /tmp/d.img && mke2fs -t ext4 -L rb_vm_ext4 -q -F /tmp/d.img && gzip -c -1 /tmp/d.img",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(f"Failed to build 64M ext4 fixture: {proc.stderr.decode('utf-8', 'replace')}")
        ext4_vdc_gz.write_bytes(proc.stdout)

    if not ext4_loop_gz.is_file():
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/amd64",
                DOCKER_IMAGE, "sh", "-c",
                "truncate -s 16M /tmp/l.img && mke2fs -t ext4 -L rb_vm_loop -q -F /tmp/l.img && gzip -c -1 /tmp/l.img",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(f"Failed to build 16M ext4 loop fixture: {proc.stderr.decode('utf-8', 'replace')}")
        ext4_loop_gz.write_bytes(proc.stdout)

    return insmod_path.read_bytes(), ext4_vdc_gz.read_bytes(), ext4_loop_gz.read_bytes()


class NewcCpioBuilder:
    """Pure-Python SVR4 newc (070701) cpio archive builder."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()
        self._ino = 1

    def _pad4(self) -> None:
        rem = self._buf.tell() % 4
        if rem:
            self._buf.write(b"\x00" * (4 - rem))

    def _emit_entry(
        self,
        path: str,
        mode: int,
        data: bytes = b"",
        rdevmajor: int = 0,
        rdevminor: int = 0,
        nlink: int = 1,
    ) -> None:
        name_b = path.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{self._ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{nlink:08x}"
            f"{0:08x}"
            f"{len(data):08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{rdevmajor:08x}"
            f"{rdevminor:08x}"
            f"{len(name_b):08x}"
            f"{0:08x}"
        ).encode("ascii")
        assert len(hdr) == 110
        self._ino += 1
        self._buf.write(hdr)
        self._buf.write(name_b)
        self._pad4()
        if data:
            self._buf.write(data)
            self._pad4()

    def add_dir(self, path: str, mode: int = 0o755) -> None:
        self._emit_entry(path.strip("/"), stat.S_IFDIR | mode, nlink=2)

    def add_file(self, path: str, data: bytes, mode: int = 0o644) -> None:
        self._emit_entry(path.strip("/"), stat.S_IFREG | mode, data=data)

    def add_symlink(self, path: str, target: str) -> None:
        self._emit_entry(path.strip("/"), stat.S_IFLNK | 0o777, data=target.encode("utf-8"))

    def add_chr(self, path: str, major: int, minor: int, mode: int = 0o666) -> None:
        self._emit_entry(path.strip("/"), stat.S_IFCHR | mode, rdevmajor=major, rdevminor=minor)

    def build(self) -> bytes:
        self._emit_entry("TRAILER!!!", 0)
        return self._buf.getvalue()

    def build_gzipped(self) -> bytes:
        return gzip.compress(self.build(), compresslevel=1)


def make_init_script() -> str:
    return """#!/bin/sh
export PATH=/bin:/sbin
export LC_ALL=C
export HOME=/root
export TERM=xterm-256color

emit() {
    echo "VM_CASE|$1|$2|$3"
}

echo ""
# 1. Early PID-1 mounts + findmnt + mountpoint
mkdir -p /proc /sys /dev /tmp /mnt/ext4 /mnt/loop /root /home /run /var/run
if mount -t proc proc /proc && mount -t sysfs sysfs /sys && mount -t devtmpfs devtmpfs /dev; then
    mkdir -p /dev/pts /dev/shm
    mount -t devpts devpts /dev/pts
    mount -t tmpfs tmpfs /tmp
    chmod 1777 /tmp /dev/shm
    if mount | grep -q "/proc" && findmnt -T /tmp >/dev/null 2>&1 && mountpoint -q /tmp; then
        emit "pid1_early_mounts" "PASS" "proc,sysfs,devtmpfs,devpts,tmpfs mounted + findmnt/mountpoint OK as PID 1"
    else
        emit "pid1_early_mounts" "FAIL" "mounts missing from /proc/self/mounts or findmnt"
    fi
else
    emit "pid1_early_mounts" "FAIL" "early mount syscall failed"
fi

# Bring up QEMU virtio_blk, loop, crc32c, and ext4 kernel drivers (hardware bringup helper)
/usr/libexec/vm-insmod /lib/modules/virtio_blk.ko /lib/modules/loop.ko /lib/modules/crc32c_generic.ko /lib/modules/crc16.ko /lib/modules/mbcache.ko /lib/modules/jbd2.ko /lib/modules/ext4.ko
i=0
while [ "$i" -lt 30 ] && [ ! -b /dev/vdc ]; do
    sleep 0.1
    i=$((i + 1))
done

# 2. blockdev ioctls on /dev/vda (64 MiB)
SZ=$(blockdev --getsize64 /dev/vda)
SS=$(blockdev --getss /dev/vda)
RO=$(blockdev --getro /dev/vda)
if [ "$SZ" = "67108864" ] && [ "$SS" = "512" ] && [ "$RO" = "0" ]; then
    emit "blockdev_ioctls" "PASS" "getsize64=$SZ getss=$SS getro=$RO"
else
    emit "blockdev_ioctls" "FAIL" "unexpected blockdev values: sz=$SZ ss=$SS ro=$RO"
fi

# 3. blkdiscard + blkdiscard -z on /dev/vdb
if blkdiscard -o 0 -l 1048576 /dev/vdb && blkdiscard -z -o 0 -l 65536 /dev/vdb; then
    emit "blkdiscard_and_zeroout" "PASS" "blkdiscard discard + zeroout succeeded on /dev/vdb"
else
    emit "blkdiscard_and_zeroout" "FAIL" "blkdiscard failed on /dev/vdb"
fi

# 4. Full sfdisk + fdisk + blkid + lsblk + wipefs on /dev/vda
if printf 'label: gpt\nstart=8192, size=2048\nstart=2048, size=2048\n' | sfdisk -q --lock=yes /dev/vda >/tmp/sfdisk.out 2>&1 && \
   sfdisk -r --lock=yes /dev/vda && \
   sfdisk --part-label /dev/vda 1 vmroot && \
   [ "$(sfdisk --part-label /dev/vda 1)" = "vmroot" ] && \
   sfdisk -A /dev/vda 1 && \
   printf 'start=12288, size=2048\n' | sfdisk -q -a /dev/vda && \
   printf ', 3072\n' | sfdisk -q -N 2 /dev/vda && \
   sfdisk --delete /dev/vda 3 && \
   sfdisk --relocate gpt-bak-mini /dev/vda && \
   sfdisk --relocate gpt-bak-std /dev/vda && \
   sfdisk --discard-free /dev/vda && \
   fdisk -l /dev/vda | grep -q "/dev/vda" && \
   lsblk /dev/vda | grep -q "vda" && \
   blkid /dev/vda | grep -q 'PTTYPE="gpt"' && \
   printf 'o\nw\n' | fdisk --wipe=always /dev/vda >/tmp/fdisk.out 2>&1 && \
   wipefs -a --lock=yes /dev/vda >/tmp/wipefs.out 2>&1; then
    emit "sfdisk_fdisk_wipefs_full" "PASS" "sfdisk full GPT (-r/--part-label/-A/-a/-N/--delete/--relocate/--discard-free), fdisk --wipe=always, lsblk, blkid, wipefs -a OK"
else
    emit "sfdisk_fdisk_wipefs_full" "FAIL" "sfdisk/fdisk/wipefs workflow failed"
fi

# 5. Real kernel ext4 mount + mountpoint + findmnt + blkid + lsblk + file I/O + df on /dev/vdc
if blkid /dev/vdc | grep -q "rb_vm_ext4" && \
   mount -t ext4 /dev/vdc /mnt/ext4 && \
   mountpoint -q /mnt/ext4 && \
   findmnt -T /mnt/ext4 | grep -q "/mnt/ext4" && \
   echo "rustbox-vm-ext4-ok" > /mnt/ext4/payload.txt && \
   grep -q "rustbox-vm-ext4-ok" /mnt/ext4/payload.txt && \
   df /mnt/ext4 >/dev/null; then
    emit "ext4_mount_findmnt_blkid_io" "PASS" "ext4 mounted on /dev/vdc, blkid/findmnt/mountpoint/df/IO verified"
else
    emit "ext4_mount_findmnt_blkid_io" "FAIL" "ext4 mount/findmnt/io failed"
fi

# 6. fallocate + punch-hole + fsfreeze -f/-u + fstrim + umount on real ext4 mount
if fallocate -l 1048576 /mnt/ext4/alloc.bin && \
   fallocate -p -o 0 -l 65536 /mnt/ext4/alloc.bin && \
   fsfreeze -f /mnt/ext4 && fsfreeze -u /mnt/ext4 && \
   fstrim -v /mnt/ext4 >/tmp/fstrim.out 2>&1 && \
   umount /mnt/ext4 && ! mountpoint -q /mnt/ext4; then
    emit "fallocate_fsfreeze_fstrim_umount" "PASS" "fallocate, punch-hole, fsfreeze freeze/unfreeze, fstrim FITRIM, and umount succeeded"
else
    umount /mnt/ext4 >/dev/null 2>&1 || true
    emit "fallocate_fsfreeze_fstrim_umount" "FAIL" "fallocate/fsfreeze/fstrim/umount failed"
fi

# 7. mkswap (mismatched 16K pagesize) + swapon --fixpgsz + /proc/swaps + blkid + swapoff on /dev/vdb
if mkswap -p 16384 -L rb_swap /dev/vdb >/tmp/mkswap.out 2>&1 && \
   swapon --fixpgsz /dev/vdb 2>/tmp/swapon_fix.err && \
   swapon --show | grep -q "/dev/vdb" && \
   grep -q "/dev/vdb" /proc/swaps && \
   blkid /dev/vdb | grep -q 'LABEL="rb_swap"' && \
   swapoff /dev/vdb && ! grep -q "/dev/vdb" /proc/swaps; then
    emit "swap_mkswap_fixpgsz_swapon_swapoff" "PASS" "mkswap -p 16384 -> swapon --fixpgsz -> /proc/swaps + LABEL preserved -> swapoff OK"
else
    swapoff /dev/vdb >/dev/null 2>&1 || true
    emit "swap_mkswap_fixpgsz_swapon_swapoff" "FAIL" "swap --fixpgsz lifecycle failed: $(cat /tmp/swapon_fix.err 2>/dev/null)"
fi

# 8. losetup -f --show + real kernel ext4 mount + umount + losetup -d
gunzip -c /etc/loop.ext4.gz > /tmp/loop.ext4
LDEV=$(losetup -f --show /tmp/loop.ext4 2>/tmp/losetup.err)
if [ -n "$LDEV" ] && losetup -a | grep -q "/tmp/loop.ext4" && \
   mount -t ext4 "$LDEV" /mnt/loop && \
   echo "loop-ok" > /mnt/loop/flag.txt && grep -q "loop-ok" /mnt/loop/flag.txt && \
   umount /mnt/loop && losetup -d "$LDEV"; then
    emit "losetup_attach_mount_detach" "PASS" "losetup attached $LDEV, mounted ext4, verified IO, unmounted, detached"
else
    umount /mnt/loop >/dev/null 2>&1 || true
    emit "losetup_attach_mount_detach" "FAIL" "losetup attach/mount/detach failed (dev=$LDEV)"
fi

# 9. dmesg + hostname + uname
if hostname rustbox-vm && [ "$(uname -n)" = "rustbox-vm" ] && dmesg | grep -q "Linux version"; then
    emit "dmesg_hostname_uname" "PASS" "dmesg readable and hostname=rustbox-vm verified"
else
    emit "dmesg_hostname_uname" "FAIL" "dmesg or hostname failed"
fi

# 10. unshare + nsenter UTS namespace isolation
NS_OUT=$(unshare -u /bin/sh -c 'hostname ns-guest && uname -n')
HOST_NOW=$(uname -n)
NSENTER_OUT=$(nsenter -t 1 -u /bin/uname -n)
if [ "$NS_OUT" = "ns-guest" ] && [ "$HOST_NOW" = "rustbox-vm" ] && [ "$NSENTER_OUT" = "rustbox-vm" ]; then
    emit "namespaces_unshare_nsenter" "PASS" "unshare UTS isolated ($NS_OUT) while PID 1 stayed $NSENTER_OUT"
else
    emit "namespaces_unshare_nsenter" "FAIL" "ns_out=$NS_OUT host=$HOST_NOW nsenter=$NSENTER_OUT"
fi

# 11. setpriv UID/GID/groups drop
SP_UID=$(setpriv --reuid=65534 --regid=65534 --clear-groups /bin/id -u)
if [ "$SP_UID" = "65534" ]; then
    emit "setpriv_privilege_drop" "PASS" "setpriv dropped uid/gid/groups to $SP_UID"
else
    emit "setpriv_privilege_drop" "FAIL" "setpriv returned '$SP_UID'"
fi

# 12. chroot in isolated directory
mkdir -p /tmp/jail/bin
cp /bin/rustbox /tmp/jail/bin/rustbox
chmod 755 /tmp/jail/bin/rustbox
/bin/rustbox ln -s /bin/rustbox /tmp/jail/bin/uname
CHROOT_OUT=$(chroot /tmp/jail /bin/uname -s)
if [ "$CHROOT_OUT" = "Linux" ]; then
    emit "chroot_isolation" "PASS" "chroot /tmp/jail /bin/uname -s returned Linux"
else
    emit "chroot_isolation" "FAIL" "chroot returned '$CHROOT_OUT'"
fi

# 13. Real signals (kill -0, kill -TERM, sh background & + wait)
sleep 60 &
BG_PID=$!
sleep 0.2
SIG_OK=0
if kill -0 "$BG_PID" 2>/dev/null && kill -TERM "$BG_PID"; then
    wait "$BG_PID" 2>/dev/null || true
    if ! kill -0 "$BG_PID" 2>/dev/null; then
        SIG_OK=1
    fi
fi
if [ "$SIG_OK" = "1" ]; then
    emit "signals_kill_and_wait" "PASS" "background sleep pid=$BG_PID terminated cleanly via kill -TERM"
else
    emit "signals_kill_and_wait" "FAIL" "kill/wait check failed"
fi

# 14. Archives & codecs (gzip, bzip2, xz, zstd, tar -cjf/-tjf, cpio newc)
mkdir -p /tmp/arc_src /tmp/arc_cpio
echo "vm-archive-ok" > /tmp/arc_src/item.txt
if gzip -c /tmp/arc_src/item.txt | gunzip -c | grep -q "vm-archive-ok" && \
   bzip2 -k /tmp/arc_src/item.txt && bunzip2 -c /tmp/arc_src/item.txt.bz2 | grep -q "vm-archive-ok" && \
   xz -c /tmp/arc_src/item.txt | unxz -c | grep -q "vm-archive-ok" && \
   zstd -q -c /tmp/arc_src/item.txt | unzstd -q -c | grep -q "vm-archive-ok" && \
   tar -cjf /tmp/arc.tbz2 -C /tmp/arc_src item.txt && tar -tjf /tmp/arc.tbz2 | grep -q "item.txt" && \
   (cd /tmp/arc_src && printf "item.txt\n" | cpio -o -H newc --quiet > /tmp/arc.cpio) && \
   (cd /tmp/arc_cpio && cpio -id --quiet < /tmp/arc.cpio && grep -q "vm-archive-ok" item.txt); then
    emit "archives_tar_cpio_all_codecs" "PASS" "gzip/bzip2/xz/zstd, tar -cjf/-tjf, and cpio newc verified in VM"
else
    emit "archives_tar_cpio_all_codecs" "FAIL" "archive/codec roundtrip failed"
fi

# 15. Developer/inspection utilities (file with externalized magic DB, readelf, command -v, hexdump, more/less)
if file /bin/rustbox | grep -q "ELF" && \
   readelf -h /bin/rustbox | grep -q "ELF64" && \
   [ "$(command -v sh)" = "/bin/sh" ] && \
   printf "ABCD" | hexdump -C | grep -q "41 42 43 44" && \
   printf "line1\nline2\n" | more >/dev/null && \
   printf "line1\nline2\n" | less >/dev/null; then
    emit "dev_tools_file_readelf_command_pagers" "PASS" "file (embedded magic), readelf, command -v, hexdump, more & less OK"
else
    emit "dev_tools_file_readelf_command_pagers" "FAIL" "dev tools check failed"
fi

# 15b. Live Linux 6.12 kernel Seccomp-BPF + Landlock (RUSTBOX_SANDBOX=strict), N77 ioctl/openat filters, N80 install -s, recursion cap, & env sanitization
SB_ERR=""
RUSTBOX_SANDBOX=strict /bin/rustbox true 2>/tmp/sb.err || SB_ERR="true:$?($(cat /tmp/sb.err))"
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox echo sandbox-ok >/tmp/sb.out 2>/tmp/sb.err || SB_ERR="echo:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox cat /proc/version >/dev/null 2>/tmp/sb.err || SB_ERR="cat:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox ls /bin >/dev/null 2>/tmp/sb.err || SB_ERR="ls:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox stat /bin/rustbox >/dev/null 2>/tmp/sb.err || SB_ERR="stat:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox grep -q Linux /proc/version 2>/tmp/sb.err || SB_ERR="grep:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    printf "a\nb\n" | RUSTBOX_SANDBOX=strict /bin/rustbox tac >/dev/null 2>/tmp/sb.err || SB_ERR="tac:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    printf "strict-gz\n" | RUSTBOX_SANDBOX=strict /bin/rustbox gzip -c | RUSTBOX_SANDBOX=strict /bin/rustbox gunzip -c | grep -q "strict-gz" 2>/tmp/sb.err || SB_ERR="gzip:$?"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox blkid /dev/vdc | grep -q "rb_vm_ext4" 2>/tmp/sb.err || SB_ERR="blkid:$?"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox lsblk /dev/vda >/dev/null 2>/tmp/sb.err || SB_ERR="lsblk:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    RUSTBOX_SANDBOX=strict /bin/rustbox findmnt -T /proc >/dev/null 2>/tmp/sb.err || SB_ERR="findmnt:$?($(cat /tmp/sb.err))"
fi
if [ -z "$SB_ERR" ]; then
    cp /bin/rustbox /tmp/vm_inst_src && chmod 755 /tmp/vm_inst_src
    RUSTBOX_SANDBOX=strict /bin/rustbox install -s -m 755 /tmp/vm_inst_src /tmp/vm_inst_dst 2>/tmp/sb.err || SB_ERR="install-s:$?($(cat /tmp/sb.err))"
    rm -f /tmp/vm_inst_src /tmp/vm_inst_dst
fi
RUSTBOX_EXEC_DEPTH=64 /bin/rustbox true 2>/dev/null
DEPTH_RC=$?
LD_OUT=$(LD_PRELOAD=/tmp/pwn.so /bin/rustbox awk 'BEGIN{print ENVIRON["LD_PRELOAD"]}')
if [ -z "$SB_ERR" ] && [ "$DEPTH_RC" = "126" ] && [ -z "$LD_OUT" ]; then
    emit "security_sandbox_strict_seccomp_landlock" "PASS" "Linux 6.12 RUSTBOX_SANDBOX=strict (Landlock ABI-5 + Seccomp openat/ioctl filters + install -s across all effect classes), depth=64->126, LD_PRELOAD stripped"
else
    emit "security_sandbox_strict_seccomp_landlock" "FAIL" "sb_err='$SB_ERR' depth_rc=$DEPTH_RC ld_out='$LD_OUT'"
fi

# 16. PID-1 switch_root onto tmpfs followed by unshare -m pivot_root + umount -l
mkdir -p /mnt/stage2
mount -t tmpfs tmpfs /mnt/stage2
mkdir -p /mnt/stage2/bin /mnt/stage2/sbin /mnt/stage2/proc /mnt/stage2/sys /mnt/stage2/dev /mnt/stage2/run /mnt/stage2/tmp
cp /bin/rustbox /mnt/stage2/bin/rustbox
chmod 755 /mnt/stage2/bin/rustbox
for cmd in sh mkdir mount umount cp chmod ln unshare pivot_root uname sync echo sleep cat; do
    ln -s /bin/rustbox "/mnt/stage2/bin/$cmd"
done
cat > /mnt/stage2/init2 << 'EOF_STAGE2'
#!/bin/sh
export PATH=/bin
PIVOT_OUT=$(/bin/rustbox unshare -m /bin/sh -c 'mkdir -p /tmp/piv && /bin/rustbox mount -t tmpfs tmpfs /tmp/piv && mkdir -p /tmp/piv/bin /tmp/piv/old && /bin/rustbox cp /bin/rustbox /tmp/piv/bin/rustbox && /bin/rustbox chmod 755 /tmp/piv/bin/rustbox && cd /tmp/piv && /bin/rustbox pivot_root . old && cd / && /bin/rustbox umount -l /old && /bin/rustbox uname -s' 2>/tmp/pivot.err)
if [ "$PIVOT_OUT" = "Linux" ]; then
    echo "VM_CASE|switch_root_and_pivot_root|PASS|PID-1 switch_root onto tmpfs + unshare-m pivot_root & umount -l succeeded"
else
    ERR_TXT=$(cat /tmp/pivot.err 2>/dev/null)
    echo "VM_CASE|switch_root_and_pivot_root|FAIL|pivot=$PIVOT_OUT err=$ERR_TXT"
fi
echo "===VM_DONE==="
sync
echo o > /proc/sysrq-trigger
sleep 2
EOF_STAGE2
chmod 755 /mnt/stage2/init2
umount /tmp >/dev/null 2>&1 || true
exec switch_root /mnt/stage2 /init2
echo "VM_CASE|switch_root_and_pivot_root|FAIL|switch_root failed to exec init2"
echo "===VM_DONE==="
sync
echo o > /proc/sysrq-trigger
sleep 2
"""


def build_initramfs(
    applets: set[str],
    mods_root: Path,
    kver: str,
    vm_insmod_bytes: bytes,
    loop_ext4_gz_bytes: bytes,
) -> bytes:
    b = NewcCpioBuilder()
    for d in (
        "bin", "sbin", "usr", "usr/libexec", "lib", "lib/modules", "etc",
        "proc", "sys", "dev", "tmp", "mnt", "mnt/ext4", "mnt/loop", "root", "home", "run", "var", "var/run",
    ):
        b.add_dir(d, 0o1777 if d == "tmp" else 0o755)
    b.add_chr("dev/console", 5, 1, 0o600)
    b.add_chr("dev/null", 1, 3, 0o666)
    b.add_chr("dev/ttyS0", 4, 64, 0o620)

    elf_bytes = ELF_PATH.read_bytes()
    b.add_file("bin/rustbox", elf_bytes, mode=0o755)
    b.add_file("usr/libexec/vm-insmod", vm_insmod_bytes, mode=0o755)

    for app in sorted(applets):
        if "/" in app or not app:
            continue
        b.add_symlink(f"bin/{app}", "/bin/rustbox")
        b.add_symlink(f"sbin/{app}", "/bin/rustbox")

    # Decompress only the 6 required QEMU kernel modules (virtio_blk, loop, ext4 + deps)
    kroot = mods_root / kver
    for rel_gz in VM_MODULES:
        src_p = kroot / rel_gz
        if not src_p.is_file():
            raise FileNotFoundError(f"Missing kernel module {src_p}")
        ko_name = Path(rel_gz).name[:-3]  # strip .gz
        b.add_file(f"lib/modules/{ko_name}", gzip.decompress(src_p.read_bytes()), mode=0o644)

    b.add_file("etc/loop.ext4.gz", loop_ext4_gz_bytes, mode=0o644)
    b.add_file("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n", mode=0o644)
    b.add_file("etc/group", b"root:x:0:\nnobody:x:65534:\n", mode=0o644)
    b.add_file("etc/hosts", b"127.0.0.1 localhost rustbox-vm\n", mode=0o644)
    b.add_file("etc/fstab", b"proc /proc proc defaults 0 0\nsysfs /sys sysfs defaults 0 0\n", mode=0o644)

    init_script = make_init_script().encode("utf-8")
    b.add_file("init", init_script, mode=0o755)
    return b.build_gzipped()


def main() -> int:
    if not shutil.which("qemu-system-x86_64"):
        raise SystemExit("qemu-system-x86_64 is required (install via brew install qemu)")
    if not ELF_PATH.is_file():
        raise SystemExit(f"missing static ELF at {ELF_PATH}")

    kernel_path, mods_root, kver = ensure_kernel_and_modules()
    vm_insmod_bytes, vdc_ext4_gz, loop_ext4_gz = ensure_vm_bringup_assets()
    applets = shipped_applets()

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    initrd_path = RUN_DIR / "initramfs.cpio.gz"
    disk_a = RUN_DIR / "disk_a.img"
    disk_b = RUN_DIR / "disk_b.img"
    disk_c = RUN_DIR / "disk_c.img"

    initrd_bytes = build_initramfs(applets, mods_root, kver, vm_insmod_bytes, loop_ext4_gz)
    initrd_path.write_bytes(initrd_bytes)

    with open(disk_a, "wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    with open(disk_b, "wb") as fh:
        fh.truncate(32 * 1024 * 1024)
    disk_c.write_bytes(gzip.decompress(vdc_ext4_gz))

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-m", "1024",
        "-smp", "2",
        "-nographic",
        "-no-reboot",
        "-kernel", str(kernel_path),
        "-initrd", str(initrd_path),
        "-append", "console=ttyS0 panic=-1 loglevel=4 sysrq_always_enabled=1 rdinit=/init",
        "-drive", f"file={disk_a},if=none,id=drv0,format=raw,discard=unmap",
        "-device", "virtio-blk-pci,drive=drv0",
        "-drive", f"file={disk_b},if=none,id=drv1,format=raw,discard=unmap",
        "-device", "virtio-blk-pci,drive=drv1",
        "-drive", f"file={disk_c},if=none,id=drv2,format=raw,discard=unmap",
        "-device", "virtio-blk-pci,drive=drv2",
        "-serial", "stdio",
        "-monitor", "none",
    ]

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    finally:
        for tmp_p in (disk_a, disk_b, disk_c, initrd_path):
            if tmp_p.exists():
                tmp_p.unlink()
    elapsed = round(time.monotonic() - t0, 2)

    out_text = proc.stdout.decode("utf-8", "replace")
    err_text = proc.stderr.decode("utf-8", "replace")
    (RUN_DIR / "last-console.log").write_text(out_text, encoding="utf-8")

    cases = []
    for ln in out_text.splitlines():
        idx = ln.find("VM_CASE|")
        if idx != -1:
            parts = ln[idx:].split("|", 3)
            if len(parts) == 4:
                cases.append({"name": parts[1], "status": parts[2], "detail": parts[3]})

    done_seen = "===VM_DONE===" in out_text
    passed = sum(1 for c in cases if c["status"] == "PASS")
    failed = sum(1 for c in cases if c["status"] != "PASS")

    import hashlib
    elf_sha256 = hashlib.sha256(ELF_PATH.read_bytes()).hexdigest()
    receipt = {
        "schema": 1,
        "elf_sha256": elf_sha256,
        "hypervisor": "qemu-system-x86_64",
        "kernel_version": kver,
        "initramfs_userland": f"pure rustbox static ELF (PID 1 /init, /bin/sh, {len(applets)} applet symlinks; + tiny /usr/libexec/vm-insmod hardware bringup helper)",
        "duration_sec": elapsed,
        "qemu_exit_code": proc.returncode,
        "vm_done_marker": done_seen,
        "total": len(cases),
        "passed": passed,
        "failed": failed,
        "cases": cases,
        "stderr_tail": err_text[-400:],
    }
    EVIDENCE_OUT.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_OUT.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"VM privileged suite: passed={passed}/{len(cases)} failed={failed} exit={proc.returncode} elapsed={elapsed}s")
    for c in cases:
        if c["status"] != "PASS":
            print(f"  FAIL {c['name']}: {c['detail']}")
    if not done_seen or len(cases) == 0:
        print("VM console tail:\n" + "\n".join(out_text.splitlines()[-40:]), file=sys.stderr)
        return 1
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
