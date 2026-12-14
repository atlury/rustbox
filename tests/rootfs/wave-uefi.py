"""Boot with private copies of QEMU's EDK2 pflash images. No host disk or NIC."""
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

from nine import fixture


def boot(work, arch, stage, packages, firmware, log):
    arm = arch == "aarch64"
    root = work / "root"
    fixture(packages, root, arch, ("efivarfs",))
    shutil.copy(stage / "rustbox-primitives", root / "rb/rustbox-primitives")
    for name in ("efibootmgr", "efivar"):
        (root / "rb" / name).symlink_to("rustbox-primitives")
    shutil.copy(Path(__file__).with_suffix(".sh"), root / "init")
    (root / "init").chmod(0o755)
    names = "".join(f"{p.relative_to(root)}\n" for p in sorted(root.rglob("*")))
    with (work / "initramfs").open("xb") as image:
        sp.run(["cpio", "-o", "-H", "newc", "-R", "0:0"], cwd=root,
               input=names.encode(), stdout=image, check=True)
    machine, cpu, console, variables = (("virt", "cortex-a72", "ttyAMA0", "arm") if arm
                                        else ("q35", "max", "ttyS0", "i386"))
    for prefix, kind in [(arch, "code"), (variables, "vars")]:
        source = firmware / f"edk2-{prefix}-{kind}.fd"
        if not source.is_file() or (log.exists() and source.samefile(log)):
            raise SystemExit(f"expected a separate regular EDK2 image: {source}")
        shutil.copyfile(source, work / f"{kind}.fd")
    cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", cpu, "-m", "768",
           "-accel", "tcg", "-nic", "none", "-display", "none", "-monitor", "none",
           "-drive", "if=pflash,format=raw,readonly=on,file=code.fd",
           "-drive", "if=pflash,format=raw,file=vars.fd",
           "-serial", "stdio", "-no-reboot", "-kernel", "kernel", "-initrd", "initramfs",
           "-append", f"console={console} rdinit=/init panic=1 quiet lsm=landlock rb_disposable_edk2=1"]
    # EDK2 registers its built-in boot entries on a normal first boot.
    # A direct kernel command line creates only the setup application.
    launch(work, cmd[:cmd.index("-kernel")], work / "prime", b"UEFI Interactive Shell")
    launch(work, cmd, log, b"EFI_PFLASH_PASS")
    # Reuse only the variable store across independent QEMU processes.
    launch(work, cmd[:-1] + [cmd[-1] + " rb_check_saved=1"], work / "second", b"EFI_SAVED_PASS")
    print(arch, "EFI_PFLASH_PASS EFI_SAVED_PASS")


def launch(work, cmd, log, marker):
    with log.open("wb") as serial:
        proc = sp.Popen(cmd, cwd=work, stdin=sp.DEVNULL, stdout=serial)
        try:
            for _ in range(600):
                time.sleep(.2)
                data = log.read_bytes()
                if marker in data:
                    return
                if proc.poll() is not None or b"EFI_PFLASH_FAIL" in data or b"Kernel panic" in data:
                    break
            raise SystemExit(f"EDK2 guest failed waiting for {marker!r}: {data[-512:]!r}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] not in ("x86_64", "aarch64"):
        raise SystemExit("wave-uefi.py ARCH STAGED_USR_BIN ALPINE_PACKAGE_DIR QEMU_DATADIR LOG")
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:]))
