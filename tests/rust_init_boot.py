# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot rust-init with a package-layout service that invokes the Rustbox multicall."""
import argparse
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_vm_privileged_tests import NewcCpioBuilder


def initramfs(init, rustbox):
    archive = NewcCpioBuilder()
    for path in ("bin", "sbin", "dev", "proc", "sys", "run", "tmp", "etc",
                 "etc/rust-init", "etc/rust-init/package", "etc/rust-init/package/services",
                 "etc/rust-init/enabled"):
        archive.add_dir(path)
    archive.add_chr("dev/console", 5, 1, 0o600)
    archive.add_chr("dev/null", 1, 3)
    archive.add_file("sbin/rust-init", init.read_bytes(), 0o755)
    archive.add_symlink("init", "sbin/rust-init")
    archive.add_file("bin/rustbox", rustbox.read_bytes(), 0o755)
    archive.add_file("etc/init.toml", b'[system]\nboot_mode = "sys"\n[logging]\ntarget = "stderr"\n')
    archive.add_file("etc/rust-init/package/services/kernel-identity.toml", b'''[[service]]
name = "kernel-identity"
runlevel = "boot"
exec = "/bin/rustbox uname -sm"
tty = "auto"
oneshot = true
''')
    archive.add_file("etc/rust-init/enabled/kernel-identity", b"")
    return archive.build()


def boot(args):
    arm = args.arch == "aarch64"
    cmd = ["qemu-system-" + args.arch]
    if arm:
        cmd += ["-machine", "virt", "-cpu", "cortex-a57"]
    console = "ttyAMA0" if arm else "ttyS0"
    with tempfile.TemporaryDirectory() as tmp:
        initrd = Path(tmp) / "initramfs.cpio"
        initrd.write_bytes(initramfs(args.init, args.rustbox))
        cmd += ["-m", "512M", "-display", "none", "-monitor", "none", "-serial", "stdio",
                "-no-reboot", "-kernel", args.kernel, "-initrd", initrd,
                "-append", f"console={console} rdinit=/init loglevel=7 panic=-1"]
        log = bytearray()
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as vm:
            try:
                deadline = time.monotonic() + args.timeout
                with selectors.DefaultSelector() as ready:
                    ready.register(vm.stdout, selectors.EVENT_READ)
                    while time.monotonic() < deadline:
                        if not ready.select(max(0, deadline - time.monotonic())):
                            break
                        data = os.read(vm.stdout.fileno(), 16384)
                        if not data:
                            break
                        log.extend(data)
                        lines = log.replace(b"\r", b"").split(b"\n")[:-1]
                        if (b"rust-init starting as PID 1" in log
                                and b"Started 'kernel-identity'" in log
                                and b"Linux " + args.arch.encode() in lines):
                            print(f"{args.arch}: rust-init PID 1 launched Rustbox uname, returned Linux {args.arch}")
                            return
            finally:
                vm.kill()
                vm.wait()
                if args.log:
                    args.log.write_bytes(log)
        raise SystemExit("rust-init service probe failed\n" + log[-3500:].decode(errors="replace"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=["x86_64", "aarch64"])
    parser.add_argument("kernel", type=Path)
    parser.add_argument("init", type=Path)
    parser.add_argument("rustbox", type=Path)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--timeout", type=int, default=60)
    boot(parser.parse_args())
