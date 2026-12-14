"""Boot the init ABI probe with only a temporary initramfs and no disks."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
out, kernels = map(Path, sys.argv[1:])
if sys.platform == "darwin":
    os.environ["DYLD_LIBRARY_PATH"] = sp.check_output(["rustc", "--print", "sysroot"], text=True).strip() + "/lib"


def probe(arch, machine, cpu, console, kernel):
    target = arch + "-unknown-linux-musl"
    deps = out / "build" / target / "release/deps"
    abi, = deps.glob("librustbox_init_abi-*.rlib")
    log = out / (arch + "-options-guest.log")
    with tempfile.TemporaryDirectory() as work:
        sp.run(["rustc", "--edition=2024", "--target", target, "-C", "linker=rust-lld",
                "-C", "panic=abort", "-C", "opt-level=z", "-Ldependency=" + str(deps),
                "--extern", "rustbox_init_abi=" + str(abi), here / "options.rs",
                "-o", Path(work) / "init"], check=True)
        image = Path(work) / "root.cpio"
        with image.open("wb") as archive:
            sp.run(["cpio", "-o", "-H", "newc"], input=b"init\n", cwd=work, stdout=archive, check=True)
        cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", cpu, "-accel", "tcg", "-m", "768",
               "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
               "-kernel", kernels / arch / kernel, "-initrd", image,
               "-append", "console=" + console + " rdinit=/init panic=1"]
        with log.open("wb") as output, sp.Popen(cmd, stdin=sp.DEVNULL, stdout=output) as vm:
            try:
                deadline = time.monotonic() + 120
                while time.monotonic() < deadline:
                    trace = log.read_bytes()
                    if b"RUSTBOX_OPTIONS_PASS" in trace.splitlines():
                        print(arch, "RUSTBOX_OPTIONS_PASS")
                        return
                    if vm.poll() is not None or b"fatal error" in trace or b"Kernel panic" in trace:
                        break
                    time.sleep(0.2)
                raise RuntimeError(f"guest failed, see {log}")
            finally:
                if vm.poll() is None:
                    vm.terminate()


probe("aarch64", "virt", "cortex-a72", "ttyAMA0", "Image")
probe("x86_64", "q35", "max", "ttyS0", "bzImage")
