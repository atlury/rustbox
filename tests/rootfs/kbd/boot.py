#!/usr/bin/env python3
"""Boot a disposable VM. Arguments: ARCH STAGED_USR_BIN ALPINE_PACKAGES KBD_CACHE LOG"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from provider import build, providers

HERE = Path(__file__).resolve().parent
from nine import fixture

GPU = ("i2c-core", "fb", "backlight", "drm_panel_orientation_quirks", "drm",
       "drm_kms_helper", "fb_sys_fops", "sysimgblt", "sysfillrect", "syscopyarea",
       "drm_shmem_helper", "virtio_dma_buf", "virtio-gpu")


def boot(work, arch, stage, packages, cache, log):
    guest = work / "root"
    modules = tuple(mod for mod in GPU if arch == "aarch64" or mod != "backlight")
    fixture(packages, guest, arch, modules)
    (guest / "gpu").write_text(" ".join(modules))
    script = guest / "init"
    shutil.copy(HERE / "init.sh", script)
    script.chmod(0o755)
    overlay, check = work / "overlay.tar.gz", work / "check.tar.gz"
    entries = build(arch, cache)
    providers.pack(entries, overlay)
    providers.pack(build(arch, cache), check)
    if overlay.read_bytes() != check.read_bytes():
        raise SystemExit("provider build differs between runs")
    providers.install(entries, guest)
    for name in ("rustbox-primitives", "rustbox-archive"):
        shutil.copy(stage / name, guest / "rb")
    for alias in ("gzip", "stty", "reset", "clear", "tty"):
        target = os.readlink(stage / alias)
        if target not in ("rustbox-primitives", "rustbox-archive"):
            raise SystemExit(f"unexpected {alias} link")
        (guest / "rb" / alias).symlink_to(target)
    names = "".join(f"{f.relative_to(guest)}\n" for f in sorted(guest.rglob("*")))
    with (work / "image").open("wb") as out:
        subprocess.run(["cpio", "-o", "-H", "newc", "-R", "0:0"], cwd=guest,
                       input=names.encode(), stdout=out, check=True)
    machine, cpu, console = (("virt", "cortex-a72", "ttyAMA0") if arch == "aarch64"
                             else ("q35", "max", "ttyS0"))
    cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", cpu, "-m", "512",
           "-accel", "tcg", "-nic", "none", "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-kernel", "kernel", "-initrd", "image",
           "-vga", "none", "-device", "virtio-gpu-pci",
           "-append", f"console={console} rdinit=/init panic=1 quiet lsm=landlock kbd_guest=1"]
    with log.open("wb") as serial:
        proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=serial)
        try:
            for _ in range(450):
                time.sleep(.2)
                data = log.read_bytes()
                if b"KBD_PASS" in data.splitlines():
                    print(arch, "KBD_PASS")
                    return
                if proc.poll() is not None or b"KBD_FAIL" in data or b"Kernel panic" in data:
                    break
            raise SystemExit(f"guest failed, see {log}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] not in providers.MACHINES:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:]))
