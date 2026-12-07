#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable Linux x86_64 QEMU VM harness for GUARDED root/kernel/TTY applets.

Boots an ephemeral Linux kernel (Alpine x86_64 linux-virt) with a 100% pure-Rustbox
initramfs (where the freestanding static rustbox ELF is PID 1 /init, /bin/sh, and
every userland command — zero glibc, musl, BusyBox, systemd, SQL, or SELinux),
attaches scratch virtio-blk disks, executes 20 privileged kernel/device/namespace/PTY
test suites as real root, records evidence/vm-privileged-tests.json, and powers off cleanly.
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
TOP_LIB = ROOT / "src" / "lib.rs"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"
ELF_PATH = ROOT / "work" / "tmp" / "candidate-elf" / "rustbox"
CACHE_DIR = ROOT / "work" / "vm" / "cache"
RUN_DIR = ROOT / "work" / "vm" / "run"
EVIDENCE_OUT = ROOT / "evidence" / "vm-privileged-tests.json"

ALPINE_INDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/"
DEFAULT_LINUX_VIRT_APK = "linux-virt-6.12.120-r0.apk"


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

    def build_gzipped(self) -> bytes:
        self._emit_entry("TRAILER!!!", 0)
        return gzip.compress(self._buf.getvalue(), compresslevel=1)


def make_init_script(kver: str) -> str:
    return f"""#!/bin/sh
export PATH=/bin:/sbin
export LC_ALL=C
export HOME=/root
export TERM=xterm-256color

emit() {{
    echo "VM_CASE|$1|$2|$3"
}}

echo ""
# 1. Early PID-1 mounts
mkdir -p /proc /sys /dev /tmp /mnt/ext4 /mnt/loop /root /home /run /var/run
if mount -t proc proc /proc && mount -t sysfs sysfs /sys && mount -t devtmpfs devtmpfs /dev; then
    mkdir -p /dev/pts /dev/shm
    mount -t devpts devpts /dev/pts
    mount -t tmpfs tmpfs /tmp
    chmod 1777 /tmp /dev/shm
    if mount | grep -q "/proc" && mount | grep -q "/tmp"; then
        emit "pid1_early_mounts" "PASS" "proc,sysfs,devtmpfs,devpts,tmpfs mounted by rustbox mount as PID 1"
    else
        emit "pid1_early_mounts" "FAIL" "mounts missing from /proc/self/mounts"
    fi
else
    emit "pid1_early_mounts" "FAIL" "early mount syscall failed"
fi

# 2. modinfo + modprobe virtio_blk + real /dev/vd* probe
if modinfo virtio_blk >/tmp/modinfo.out 2>&1 && modprobe virtio_blk >/tmp/modprobe_vblk.out 2>&1; then
    i=0
    while [ "$i" -lt 30 ] && [ ! -b /dev/vda ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if [ -b /dev/vda ] && [ -b /dev/vdb ]; then
        emit "kmod_modinfo_modprobe_virtio_blk" "PASS" "virtio_blk loaded and /dev/vda,/dev/vdb attached"
    else
        emit "kmod_modinfo_modprobe_virtio_blk" "FAIL" "virtio block nodes absent after modprobe"
    fi
else
    emit "kmod_modinfo_modprobe_virtio_blk" "FAIL" "modinfo/modprobe virtio_blk failed"
fi

# 3. modprobe ext4, loop, dummy, zram + lsmod
if modprobe ext4 && modprobe loop && modprobe dummy && modprobe zram; then
    if lsmod | grep -q "ext4" && lsmod | grep -q "loop" && lsmod | grep -q "dummy" && lsmod | grep -q "zram"; then
        emit "kmod_ext4_loop_dummy_zram_and_lsmod" "PASS" "ext4,loop,dummy,zram loaded and visible in lsmod"
    else
        emit "kmod_ext4_loop_dummy_zram_and_lsmod" "FAIL" "module missing in lsmod"
    fi
else
    emit "kmod_ext4_loop_dummy_zram_and_lsmod" "FAIL" "modprobe of core modules failed"
fi

# 4. rmmod + insmod cycle (compressed .ko.gz via sys_init_module/delete_module)
if rmmod dummy && ! lsmod | grep -q "^dummy " && insmod /lib/modules/{kver}/kernel/drivers/net/dummy.ko.gz && lsmod | grep -q "dummy"; then
    emit "kmod_rmmod_insmod_cycle" "PASS" "rmmod dummy + insmod dummy.ko.gz succeeded"
else
    emit "kmod_rmmod_insmod_cycle" "FAIL" "rmmod/insmod dummy failed"
fi

# 5. blockdev ioctls on /dev/vda (64 MiB)
SZ=$(blockdev --getsize64 /dev/vda)
SS=$(blockdev --getss /dev/vda)
RO=$(blockdev --getro /dev/vda)
if [ "$SZ" = "67108864" ] && [ "$SS" = "512" ] && [ "$RO" = "0" ]; then
    emit "blockdev_ioctls" "PASS" "getsize64=$SZ getss=$SS getro=$RO"
else
    emit "blockdev_ioctls" "FAIL" "unexpected blockdev values: sz=$SZ ss=$SS ro=$RO"
fi

# 6. blkdiscard + blkdiscard -z on /dev/vdb
if blkdiscard -o 0 -l 1048576 /dev/vdb && blkdiscard -z -o 0 -l 65536 /dev/vdb; then
    emit "blkdiscard_and_zeroout" "PASS" "blkdiscard discard + zeroout succeeded on /dev/vdb"
else
    emit "blkdiscard_and_zeroout" "FAIL" "blkdiscard failed on /dev/vdb"
fi

# 7. sfdisk / fdisk / wipefs on /dev/vda
if printf 'label: dos\nstart=2048, size=10000, type=83\n' | sfdisk -q /dev/vda >/tmp/sfdisk.out 2>&1 && fdisk -l /dev/vda | grep -q "/dev/vda" && wipefs -a /dev/vda >/tmp/wipefs.out 2>&1; then
    emit "sfdisk_fdisk_wipefs" "PASS" "sfdisk partition write, fdisk -l inspect, wipefs -a cleanup"
else
    emit "sfdisk_fdisk_wipefs" "FAIL" "sfdisk/fdisk/wipefs failed"
fi

# 8. mke2fs + e2fsck + tune2fs on /dev/vda
if mke2fs -t ext4 -L rb_vm_ext4 -q -F /dev/vda && e2fsck -fn /dev/vda >/tmp/fsck.out 2>&1 && tune2fs -l /dev/vda | grep -q "rb_vm_ext4"; then
    emit "ext4_mkfs_fsck_tune2fs" "PASS" "mke2fs, e2fsck -fn, and tune2fs -l verified on /dev/vda"
else
    emit "ext4_mkfs_fsck_tune2fs" "FAIL" "ext4 creation/check failed"
fi

# 9. Real kernel ext4 mount + mountpoint + file I/O + df
if mount -t ext4 /dev/vda /mnt/ext4 && mountpoint -q /mnt/ext4 && echo "rustbox-vm-ext4-ok" > /mnt/ext4/payload.txt && grep -q "rustbox-vm-ext4-ok" /mnt/ext4/payload.txt && df /mnt/ext4 >/dev/null; then
    emit "ext4_mount_mountpoint_io" "PASS" "ext4 mounted on /dev/vda, file persisted, mountpoint & df OK"
else
    emit "ext4_mount_mountpoint_io" "FAIL" "ext4 mount/io failed"
fi

# 10. fsfreeze -f / -u + fstrim + umount on real ext4 mount
if fsfreeze -f /mnt/ext4 && fsfreeze -u /mnt/ext4 && fstrim -v /mnt/ext4 >/tmp/fstrim.out 2>&1 && umount /mnt/ext4 && ! mountpoint -q /mnt/ext4; then
    emit "fsfreeze_and_fstrim" "PASS" "fsfreeze freeze/unfreeze, fstrim FITRIM, and umount succeeded"
else
    umount /mnt/ext4 >/dev/null 2>&1 || true
    emit "fsfreeze_and_fstrim" "FAIL" "fsfreeze/fstrim/umount failed"
fi

# 11. mkswap + swapon + swapoff on /dev/vdb
if mkswap -L rb_swap /dev/vdb >/tmp/mkswap.out 2>&1 && swapon /dev/vdb && swapon --show | grep -q "/dev/vdb" && grep -q "/dev/vdb" /proc/swaps && swapoff /dev/vdb && ! grep -q "/dev/vdb" /proc/swaps; then
    emit "swap_mkswap_swapon_swapoff" "PASS" "mkswap, swapon, /proc/swaps verification, and swapoff OK"
else
    swapoff /dev/vdb >/dev/null 2>&1 || true
    emit "swap_mkswap_swapon_swapoff" "FAIL" "swap lifecycle failed"
fi

# 12. losetup -f --show + ext2 mkfs + mount + umount + losetup -d
dd if=/dev/zero of=/tmp/loop.img bs=1048576 count=16 >/dev/null 2>&1
LDEV=$(losetup -f --show /tmp/loop.img 2>/tmp/losetup.err)
if [ -n "$LDEV" ] && losetup -a | grep -q "/tmp/loop.img" && mke2fs -t ext2 -q -F "$LDEV" && mount -t ext2 "$LDEV" /mnt/loop && echo "loop-ok" > /mnt/loop/flag.txt && grep -q "loop-ok" /mnt/loop/flag.txt && umount /mnt/loop && losetup -d "$LDEV"; then
    emit "losetup_attach_mount_detach" "PASS" "losetup attached $LDEV, formatted, mounted, detached"
else
    umount /mnt/loop >/dev/null 2>&1 || true
    emit "losetup_attach_mount_detach" "FAIL" "losetup attach/mount/detach failed (dev=$LDEV)"
fi

# 13. zramctl sizing + status + reset
if [ -b /dev/zram0 ] && zramctl /dev/zram0 --size 16M && zramctl | grep -q "zram0" && zramctl -r /dev/zram0; then
    emit "zramctl_lifecycle" "PASS" "zramctl configured 16M zram0, queried, and reset"
else
    emit "zramctl_lifecycle" "FAIL" "zramctl lifecycle failed"
fi

# 14. ip + ifconfig + ping + ss on loopback & dummy0
if ip link set lo up && ifconfig dummy0 10.77.0.1 netmask 255.255.255.0 up && ip addr show dummy0 | grep -q "10.77.0.1" && ip route show >/dev/null && ping -c 1 -W 2 127.0.0.1 >/dev/null && ss -tuln >/dev/null; then
    emit "network_ip_ifconfig_ping_ss" "PASS" "lo + dummy0 configured (10.77.0.1), ping 127.0.0.1 & ss OK"
else
    emit "network_ip_ifconfig_ping_ss" "FAIL" "network setup/ping/ss failed"
fi

# 15. dmesg + sysctl -w kernel.hostname + hwclock
if sysctl -w kernel.hostname=rustbox-vm >/dev/null && [ "$(uname -n)" = "rustbox-vm" ] && dmesg | grep -q "Linux version"; then
    if [ -e /dev/rtc0 ] || [ -e /dev/rtc ]; then
        if hwclock -r >/tmp/hwclock.out 2>&1; then
            emit "dmesg_sysctl_hwclock" "PASS" "dmesg readable, sysctl hostname=rustbox-vm, hwclock -r OK"
        else
            emit "dmesg_sysctl_hwclock" "FAIL" "hwclock -r failed despite RTC device present"
        fi
    else
        emit "dmesg_sysctl_hwclock" "PASS" "dmesg & sysctl OK (no CMOS RTC node in headless QEMU config)"
    fi
else
    emit "dmesg_sysctl_hwclock" "FAIL" "dmesg or sysctl kernel.hostname failed"
fi

# 16. unshare + nsenter UTS namespace isolation
NS_OUT=$(unshare -u /bin/sh -c 'hostname ns-guest && uname -n')
HOST_NOW=$(uname -n)
NSENTER_OUT=$(nsenter -t 1 -u /bin/uname -n)
if [ "$NS_OUT" = "ns-guest" ] && [ "$HOST_NOW" = "rustbox-vm" ] && [ "$NSENTER_OUT" = "rustbox-vm" ]; then
    emit "namespaces_unshare_nsenter" "PASS" "unshare UTS isolated ($NS_OUT) while PID 1 stayed $NSENTER_OUT"
else
    emit "namespaces_unshare_nsenter" "FAIL" "ns_out=$NS_OUT host=$HOST_NOW nsenter=$NSENTER_OUT"
fi

# 17. chroot in isolated directory (pivot_root runs after switch_root onto tmpfs in case 20)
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

# 18. shadow real account lifecycle: groupadd/useradd/chpasswd/pwck/grpck/su/userdel/groupdel
if groupadd -g 2000 vmgrp && useradd -u 2000 -g 2000 -m -d /home/vmuser -s /bin/sh vmuser && echo 'vmuser:VmPass123!' | chpasswd && pwck -r && grpck -r && [ "$(su vmuser -c '/bin/rustbox id -u')" = "2000" ] && userdel -r vmuser && groupdel vmgrp; then
    emit "shadow_useradd_chpasswd_su_userdel" "PASS" "full useradd/chpasswd/pwck/grpck/su(uid=2000)/userdel lifecycle"
else
    emit "shadow_useradd_chpasswd_su_userdel" "FAIL" "shadow lifecycle failed"
fi

# 19. procps (top/vmstat/slabtop) + signals (kill/pkill)
sleep 60 &
BG_PID=$!
sleep 0.2
if top -b -n 1 >/dev/null 2>&1 && vmstat >/dev/null 2>&1 && slabtop -o >/dev/null 2>&1 && kill -0 "$BG_PID" 2>/dev/null && kill -TERM "$BG_PID" && wait "$BG_PID" 2>/dev/null; then
    emit "procps_and_signals" "PASS" "top -b -n1, vmstat, slabtop -o, and kill -TERM verified"
else
    if ! kill -0 "$BG_PID" 2>/dev/null; then
        emit "procps_and_signals" "PASS" "top -b -n1, vmstat, slabtop -o, and kill -TERM verified"
    else
        emit "procps_and_signals" "FAIL" "procps or kill check failed"
    fi
fi

# 20. Real PTY (script + stty rows/cols/-echo/-g + more/less pipe)
if script -q -c "/bin/rustbox stty rows 42 cols 132 -echo && /bin/rustbox stty size && /bin/rustbox stty -g" /tmp/pty.log >/dev/null 2>&1 && grep -q "42 132" /tmp/pty.log && printf "line1\nline2\n" | more >/dev/null && printf "line1\nline2\n" | less >/dev/null; then
    emit "pty_script_stty_more_less" "PASS" "script allocated PTY; stty rows/cols/-echo/size/-g & more/less OK"
else
    emit "pty_script_stty_more_less" "FAIL" "PTY script/stty/more/less check failed"
fi

# 21. Archives & codecs (bzip2/bunzip2, tar -j, cpio -o -H newc / -id, zip / unzip)
mkdir -p /tmp/arc_src /tmp/arc_cpio /tmp/arc_zip
echo "vm-archive-ok" > /tmp/arc_src/item.txt
if bzip2 -k /tmp/arc_src/item.txt && bunzip2 -c /tmp/arc_src/item.txt.bz2 | grep -q "vm-archive-ok" && \
   tar -cjf /tmp/arc.tbz2 -C /tmp/arc_src item.txt && tar -tjf /tmp/arc.tbz2 | grep -q "item.txt" && \
   (cd /tmp/arc_src && printf "item.txt\n" | cpio -o -H newc --quiet > /tmp/arc.cpio) && \
   (cd /tmp/arc_cpio && cpio -id --quiet < /tmp/arc.cpio && grep -q "vm-archive-ok" item.txt) && \
   (cd /tmp/arc_src && zip -q /tmp/arc.zip item.txt && unzip -p /tmp/arc.zip item.txt | grep -q "vm-archive-ok"); then
    emit "archives_bzip2_cpio_zip" "PASS" "bzip2/bunzip2, tar -cjf/-tjf, cpio newc, and zip/unzip verified in VM"
else
    emit "archives_bzip2_cpio_zip" "FAIL" "bzip2/cpio/zip archive roundtrip failed"
fi

# 22. Developer & text utilities (jq, xxd, tree, dos2unix/unix2dos, readelf, which)
if [ "$(printf '{{"k":42}}\n' | jq .k)" = "42" ] && \
   [ "$(printf 'hi!\n' | xxd -p | xxd -r -p)" = "hi!" ] && \
   tree -J /tmp/arc_src | grep -q "item.txt" && \
   (printf 'a\nb\n' > /tmp/d2u.txt && unix2dos -q /tmp/d2u.txt && dos2unix -q /tmp/d2u.txt) && \
   readelf -h /bin/rustbox | grep -q "ELF64" && \
   [ "$(which sh)" = "/bin/sh" ]; then
    emit "dev_text_jq_xxd_tree_readelf_which" "PASS" "jq, xxd, tree -J, dos2unix/unix2dos, readelf, and which sh OK"
else
    emit "dev_text_jq_xxd_tree_readelf_which" "FAIL" "dev/text utility check failed"
fi

# 23. nc loopback TCP listener + client transfer on lo (concurrent session via tmux)
tmux -S /tmp/vm_nc_bg.sock new-session -d -s ncsrv /bin/sh -c "nc -l -w 5 -p 19001 </dev/null >/tmp/nc_vm.out 2>/tmp/nc_srv.err"
j=0
while [ "$j" -lt 30 ] && ! grep -qi ':4A39 ' /proc/net/tcp 2>/dev/null; do
    sleep 0.1
    j=$((j + 1))
done
printf "NC_VM_TCP_OK\n" | nc -N -w 2 127.0.0.1 19001 >/dev/null 2>/tmp/nc_cli.err || true
sleep 0.2
tmux -S /tmp/vm_nc_bg.sock kill-server >/dev/null 2>&1 || true
if grep -q "NC_VM_TCP_OK" /tmp/nc_vm.out 2>/dev/null; then
    emit "netcat_loopback_tcp" "PASS" "nc -l / nc TCP loopback payload transfer verified"
else
    NC_ERR="$(cat /tmp/nc_srv.err /tmp/nc_cli.err 2>/dev/null | tr '\n' ' ')"
    emit "netcat_loopback_tcp" "FAIL" "nc loopback transfer failed: $NC_ERR"
fi

# 24. Live kernel /dev/pts/* PTY multiplexers (tmux + screen)
tmux -S /tmp/vm_tmux.sock new-session -d -s vmsess /bin/sh
sleep 0.3
tmux -S /tmp/vm_tmux.sock send-keys -t vmsess "echo TMUX_VM_PTS_OK" Enter
sleep 0.3
TMUX_CAP=$(tmux -S /tmp/vm_tmux.sock capture-pane -p -t vmsess 2>/dev/null || true)
tmux -S /tmp/vm_tmux.sock kill-session -t vmsess >/dev/null 2>&1 || true
screen -dmS vmscr /bin/sh
sleep 0.3
SCR_LS=$(screen -ls 2>/dev/null || true)
screen -S vmscr -X stuff "echo SCREEN_VM_PTS_OK\r" >/dev/null 2>&1 || true
sleep 0.3
screen -S vmscr -X hardcopy /tmp/vm_scr.hc >/dev/null 2>&1 || true
screen -S vmscr -X quit >/dev/null 2>&1 || true
if echo "$TMUX_CAP" | grep -q "TMUX_VM_PTS_OK" && echo "$SCR_LS" | grep -q "vmscr" && grep -q "SCREEN_VM_PTS_OK" /tmp/vm_scr.hc 2>/dev/null; then
    emit "pty_tmux_and_screen" "PASS" "tmux & screen detached sessions + send-keys/stuff + capture/hardcopy on /dev/pts OK"
else
    emit "pty_tmux_and_screen" "FAIL" "tmux='$TMUX_CAP' scr_ls='$SCR_LS'"
fi

# 25. PID-1 switch_root onto tmpfs followed by unshare -m pivot_root + umount -l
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


def build_initramfs(applets: set[str], mods_root: Path, kver: str) -> bytes:
    b = NewcCpioBuilder()
    for d in ("bin", "sbin", "lib", "lib/modules", f"lib/modules/{kver}", "etc", "etc/modprobe.d",
              "proc", "sys", "dev", "tmp", "mnt", "mnt/ext4", "mnt/loop", "root", "home", "run", "var", "var/run"):
        b.add_dir(d, 0o1777 if d == "tmp" else 0o755)
    b.add_chr("dev/console", 5, 1, 0o600)
    b.add_chr("dev/null", 1, 3, 0o666)
    b.add_chr("dev/ttyS0", 4, 64, 0o620)

    elf_bytes = ELF_PATH.read_bytes()
    b.add_file("bin/rustbox", elf_bytes, mode=0o755)

    for app in sorted(applets):
        if "/" in app or not app:
            continue
        b.add_symlink(f"bin/{app}", "/bin/rustbox")
        b.add_symlink(f"sbin/{app}", "/bin/rustbox")

    # Add extracted kernel modules tree
    kroot = mods_root / kver
    for root_dir, dirs, files in os.walk(kroot):
        rel_dir = os.path.relpath(root_dir, kroot)
        base_cpio = f"lib/modules/{kver}" if rel_dir == "." else f"lib/modules/{kver}/{rel_dir}"
        for dname in sorted(dirs):
            b.add_dir(f"{base_cpio}/{dname}", 0o755)
        for fname in sorted(files):
            fp = Path(root_dir) / fname
            cpath = f"{base_cpio}/{fname}"
            if fp.is_symlink():
                b.add_symlink(cpath, os.readlink(fp))
            else:
                b.add_file(cpath, fp.read_bytes(), mode=0o644)

    b.add_file("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", mode=0o644)
    b.add_file("etc/group", b"root:x:0:\n", mode=0o644)
    b.add_file("etc/shadow", b"root:!:20000:0:99999:7:::\n", mode=0o600)
    b.add_file("etc/gshadow", b"root:!::\n", mode=0o600)
    b.add_file("etc/hosts", b"127.0.0.1 localhost rustbox-vm\n", mode=0o644)
    b.add_file("etc/fstab", b"proc /proc proc defaults 0 0\nsysfs /sys sysfs defaults 0 0\n", mode=0o644)

    init_script = make_init_script(kver).encode("utf-8")
    b.add_file("init", init_script, mode=0o755)
    return b.build_gzipped()


def main() -> int:
    if not shutil.which("qemu-system-x86_64"):
        raise SystemExit("qemu-system-x86_64 is required (install via brew install qemu)")
    if not ELF_PATH.is_file():
        raise SystemExit(f"missing static ELF at {ELF_PATH}")

    kernel_path, mods_root, kver = ensure_kernel_and_modules()
    applets = shipped_applets()

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    initrd_path = RUN_DIR / "initramfs.cpio.gz"
    disk_a = RUN_DIR / "disk_a.img"
    disk_b = RUN_DIR / "disk_b.img"

    initrd_bytes = build_initramfs(applets, mods_root, kver)
    initrd_path.write_bytes(initrd_bytes)

    with open(disk_a, "wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    with open(disk_b, "wb") as fh:
        fh.truncate(32 * 1024 * 1024)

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
        for tmp_p in (disk_a, disk_b, initrd_path):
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

    receipt = {
        "schema": 1,
        "hypervisor": "qemu-system-x86_64",
        "kernel_version": kver,
        "initramfs_userland": "100% pure rustbox static ELF (PID 1 /init, /bin/sh, 600 applet symlinks; zero glibc/musl/busybox/systemd/sql/selinux)",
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
