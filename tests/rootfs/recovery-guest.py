"""Run a locally built recovery overlay in a disposable QEMU initramfs."""
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time

from nine import fixture
import providers


def boot(work, arch, package, alpine, log):
    # Keep only the kernel and BusyBox from the common fixture. Every library,
    # including the dynamic loader, must come from the recovery archive.
    fixture(alpine, work / "base", arch)
    root = work / "guest"
    entries = {}
    with tarfile.open(package, "r:gz") as src:
        for item in src:
            if item.name in entries or not (item.issym() or item.isfile()):
                raise ValueError(item.name)
            data = item.linkname if item.issym() else src.extractfile(item).read()
            if item.mode != providers.mode(data) or item.uid or item.gid or item.mtime:
                raise ValueError(f"unexpected metadata {item.name}")
            entries[item.name] = data
    providers.install(entries, root)
    for name in ("bin", "dev", "proc", "sys", "tmp", "run"):
        (root / name).mkdir()
    shutil.copy(work / "base/bin/busybox", root / "bin")
    (root / "bin/sh").symlink_to("busybox")
    shutil.copy(Path(__file__).with_suffix(".sh"), root / "init")
    (root / "init").chmod(0o755)
    paths = "".join(f"{f.relative_to(root)}\n" for f in sorted(root.rglob("*")))
    with (work / "image").open("xb") as image:
        sp.run(["cpio", "-o", "-H", "newc", "-R", "0:0"], cwd=root, input=paths.encode(),
               stdout=image, check=True)
    machine, cpu, console = (("virt", "cortex-a72", "ttyAMA0") if arch == "aarch64"
                             else ("q35", "max", "ttyS0"))
    cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", cpu, "-m", "512",
           "-accel", "tcg", "-nic", "none", "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-kernel", "kernel", "-initrd", "image",
           "-append", f"console={console} rdinit=/init panic=1 quiet rb_recovery_test=1"]
    needed = {b"EXT_RECOVERY_PASS", b"EXT_REPAIR_PASS"}
    if "usr/bin/partprobe" in entries:
        needed.add(b"PARTPROBE_PASS")
    with log.open("wb") as serial:
        proc = sp.Popen(cmd, cwd=work, stdin=sp.DEVNULL, stdout=serial)
        try:
            for _ in range(600):
                time.sleep(.2)
                data = log.read_bytes()
                if needed.issubset(data.splitlines()):
                    print(arch, *sorted(m.decode() for m in needed))
                    return
                if proc.poll() is not None or b"RECOVERY_FAIL" in data or b"Kernel panic" in data:
                    break
            raise SystemExit(f"guest failed, see {log}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in providers.MACHINES:
        raise SystemExit("recovery-guest.py ARCH ARCHIVE ALPINE_PACKAGE_DIR SERIAL_LOG")
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:]))
