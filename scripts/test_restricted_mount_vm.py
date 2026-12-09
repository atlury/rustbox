#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise setuid mount ownership on a diskless Linux guest.

Usage: python3 scripts/test_restricted_mount_vm.py /path/to/static/rustbox
Requires the cached linux-virt kernel, QEMU, and the local amd64 alpine:3.21
image for its independent shell and mount utilities.
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

from run_vm_privileged_tests import NewcCpioBuilder, ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    image = NewcCpioBuilder()
    for directory in ("bin", "lib", "etc", "proc", "run", "dev", "mnt", "mnt/test"):
        image.add_dir(directory)
    for path in ("bin/busybox", "lib/ld-musl-x86_64.so.1"):
        data = subprocess.check_output([
            "docker", "run", "--rm", "--pull=never", "--network=none", "--platform=linux/amd64",
            "alpine:3.21", "/bin/cat", "/" + path,
        ])
        image.add_file(path, data, 0o755)
    image.add_file("bin/rustbox", args.elf.read_bytes(), 0o4755)
    for name in ("mount", "umount"):
        image.add_symlink("bin/" + name, "/bin/rustbox")
    image.add_symlink("bin/sh", "/bin/busybox")
    image.add_chr("dev/console", 5, 1)
    image.add_chr("dev/null", 1, 3)
    image.add_file("etc/fstab", b"tmpfs /mnt/test tmpfs user 0 0\n")
    image.add_file("etc/passwd", b"root:x:0:0::/:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n")
    image.add_file("etc/group", b"root:x:0:\nalice:x:1000:\n")
    image.add_file("init", b"""#!/bin/sh
set -eux
trap '/bin/busybox poweroff -f' EXIT
/bin/busybox mount -t proc proc /proc
/bin/busybox chmod 755 /
alice() { /bin/busybox su -s /bin/sh alice -c "$1"; }
alice '/bin/mount /mnt/test'
alice '/bin/umount /mnt/test'
alice '/bin/mount /mnt/test'
/bin/busybox mount -t tmpfs other /mnt/test
if alice '/bin/umount tmpfs'; then exit 1; fi
/bin/busybox umount /mnt/test
/bin/busybox umount /mnt/test
/bin/busybox mount -t tmpfs -o mode=0755 tmpfs /mnt/test
if alice '/bin/umount /mnt/test'; then exit 1; fi
/bin/busybox mountpoint -q /mnt/test
alice '/bin/mount /mnt/test'
if alice '/bin/umount /mnt/test /mnt/test'; then exit 1; fi
/bin/busybox mountpoint -q /mnt/test
echo RUSTBOX_MOUNT_ID_TEST_PASSED
""", 0o755)
    with tempfile.TemporaryDirectory() as tmp:
        initrd = Path(tmp) / "initrd.gz"
        initrd.write_bytes(image.build_gzipped())
        result = subprocess.run([
            "qemu-system-x86_64", "-cpu", "max", "-m", "768", "-device", "virtio-rng-pci",
            "-nic", "none", "-nographic", "-no-reboot",
            "-kernel", str(ROOT / "work/vm/cache/vmlinuz-virt"), "-initrd", str(initrd),
            "-append", "console=ttyS0 quiet panic=1 rdinit=/init",
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, check=True)
    print(result.stdout.decode(errors="replace"))
    return int(b"RUSTBOX_MOUNT_ID_TEST_PASSED" not in result.stdout.splitlines())


if __name__ == "__main__":
    raise SystemExit(main())
