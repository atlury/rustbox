"""Exercise staged commands in an ephemeral Linux root with restricted virtual networking and no disk."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from nine import fixture, boot

here = Path(__file__).parent
if sys.platform == "darwin":
    os.environ["DYLD_LIBRARY_PATH"] = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip() + "/lib"


def populate(root, arch, stage, packages):
    fixture(packages, root, arch, ("llc", "stp", "bridge", "dummy", "loop", "overlay", "squashfs", "lz4_compress", "zram", "crc16", "mbcache", "jbd2", "ext4",
              "usb-common", "usbcore", "xhci-hcd", "xhci-pci", "af_packet", "failover", "net_failover", "virtio_net"))
    subprocess.run(["make", "-C", here.resolve().parents[1], "install-net-diagnostics",
                    "DESTDIR=" + str(root), "PREFIX=/usr"], check=True)
    # Only the final overlay contains this schedule. Observe writes in the upper layer.
    base = root.parent / "lower"
    shutil.copytree(root / "bin", base / "bin", symlinks=True)
    shutil.copytree(root / "lib", base / "lib", symlinks=True)
    (base / "etc").mkdir()
    (base / "sbin").mkdir()
    shutil.copy(stage / "rust-init", base / "sbin/getty")
    table = base / "etc/rustbox.crontab"
    table.write_text("* * * * * test -f /base/etc/rustbox.crontab && echo upper >/ok && "
                     "test -f /overlay/upper/ok && test ! -e /base/ok && echo WAVE_PASS >/dev/console\n")
    table.chmod(0o600)
    subprocess.run(["mksquashfs", base, root / "base.sqfs", "-all-root", "-noappend",
                    "-processors", "1", "-quiet", "-no-progress"], check=True)
    binaries = ("rustbox-primitives", "rustbox-archive", "rustbox-accounts", "rust-init", "bc", "rustbox-elf")
    for name in binaries:
        shutil.copy(stage / name, root / "rb")
    for f in stage.iterdir():
        if f.is_symlink() and os.readlink(f) in binaries:
            (root / "rb" / f.name).symlink_to(os.readlink(f))
    shutil.copytree(here / "fixture", root / "fixture")
    subprocess.run(["rustc", "--edition=2024", "--target", arch+"-unknown-linux-musl",
                    "-C", "linker=rust-lld", "-C", "debuginfo=2", here / "wave-clock.rs",
                    "-o", root / "wave-clock"], check=True)
    subprocess.run([os.environ.get("LLVM_OBJCOPY", "llvm-objcopy"),
                    "--compress-debug-sections=zlib", root / "wave-clock", root / "packed-clock"], check=True)
    for f in here.glob("wave-*.sh"):
        shutil.copy(f, root / f.name)
    shutil.copy(here / "wave.sh", root / "init")
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "wave-label", root / "ext.img", "4M"], check=True)
    loader = "lib/ld-linux-aarch64.so.1" if arch == "aarch64" else "lib64/ld-linux-x86-64.so.2"
    packages = [(f"glibc-2.39-{arch}-sysroot.tar.gz", ["sbin/ldconfig", "lib64/libc.so.6",loader]),
                (f"gcc-14.2.0-binutils-2.42-{arch}.tar.gz", ["binutils/usr/local/bin/addr2line"])]
    for package, members in packages:
        with tarfile.open(Path(sys.argv[5]) / package) as archive:
            for member in members:
                path = root / member.removeprefix("binutils/")
                path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    f = archive.extractfile(member)
                except KeyError:
                    f = archive.extractfile("./"+member)
                path.write_bytes(f.read())
                path.chmod(0o755)


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] not in ("aarch64", "x86_64"):
        raise SystemExit("wave.py ARCH STAGED_USR_BIN ALPINE_PACKAGE_DIR SERIAL_LOG TOOLCHAIN_DIR")
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:5]), prepare=populate,
             cmdline="debug_init overlayroot=erofs rootimage=/base.sqfs")
    serial = Path(sys.argv[4]).read_bytes()
    if b"_SKIP" in serial or b"shell-tty" in serial:
        raise SystemExit("incomplete workload or unexpected shell")
    expected = b"""
        LOGGING GETTY SNTP DHCP EXTERNAL_NET CONSOLE TERMINAL EXTRA_CONSOLE WAVE_PROCESS WAVE_EFI
        WAVE_RSYNC EFI_SELECT WAVE_ADMIN HARDWARE_PCI HARDWARE_USB MDEV_REMOVE MDEV STORAGE_IMAGES
        STORAGE_EXT STORAGE_THAW STORAGE_SWAP IOSTAT_DISK STORAGE_LOOP STORAGE_ZRAM STORAGE GPGV NFT_FILTER
        LINK_REPORTS WAVE_JOBS LDCONFIG TOOLCHAIN CRONTAB RTC MOUNT SWITCH_ROOT PIVOT_ROOT WAVE
    """.split()
    found = re.findall(rb"(?m)^([A-Z_]+)_PASS\r?$", serial)
    if found != expected or b"Overlay root mounted" not in serial:
        raise SystemExit(f"incomplete guest run, received {found}")
    print(len(found), "workload markers")
