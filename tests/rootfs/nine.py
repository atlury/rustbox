"""Boot the last nine command checks in a disposable, loopback-only guest."""
import gzip
import os
from pathlib import Path
import secrets
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import zlib


def fixture(pkgs, root, arch, extra=()):
    # Only regular files on this list enter the guest. Use trusted local Alpine
    # packages. Never run their installation scripts or import host /etc files.
    loader = f"ld-musl-{arch}.so.1"
    modules = ("crc32c_generic", "libcrc32c", "nfnetlink", "nf_tables", *extra)
    wanted = {"busybox": ["bin/busybox"], "musl": [f"lib/{loader}"],
              "openssh-server": ["usr/sbin/sshd"],
              "openssh-server-common": ["usr/lib/ssh/sshd-session", "usr/lib/ssh/sshd-auth"],
              "openssh-keygen": ["usr/bin/ssh-keygen"], "libcrypto3": ["usr/lib/libcrypto.so.3"],
              "zlib": ["usr/lib/libz.so.1.4"],
              "virt": ["boot/vmlinuz-virt", *(f"{m}.ko.gz" for m in modules)]}
    pending = set(sum(wanted.values(), []))
    for package in wanted:
        with tarfile.open(pkgs / (package + ".apk"), "r:gz", ignore_zeros=True) as archive:
            for entry in archive:
                name = Path(entry.name).name if entry.name.endswith(".ko.gz") else entry.name
                if not entry.isfile() or name not in pending:
                    continue
                data = archive.extractfile(entry).read()
                pending.remove(name)
                if name.endswith(".ko.gz"):
                    name, data = name[:-3], gzip.decompress(data)
                dest = root / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(entry.mode & 0o755)
    if pending:
        raise SystemExit(f"missing guest files {pending}")
    (root / f"lib/libc.musl-{arch}.so.1").symlink_to(loader)
    (root / "usr/lib/libz.so.1").symlink_to("libz.so.1.4")
    (root / "bin/sh").symlink_to("busybox")
    for directory in "dev proc sys run tmp etc/ssh home root var/empty rb".split():
        (root / directory).mkdir(parents=True, exist_ok=True)
    kernel = root / "boot/vmlinuz-virt"
    data = kernel.read_bytes()
    kernel.unlink()
    if arch == "aarch64":
        data = zlib.decompress(data[int.from_bytes(data[8:12], "little"):], 31)
    (root.parent / "kernel").write_bytes(data)


def boot(work, arch, stage, packages, log, prepare=None, cmdline="", *, console_login=False, lan=True, until_exit=False, record_disk=False, cpus=1, timeout=180):
    root = work / "guest"
    if prepare:
        prepare(root, arch, stage, packages)
    else:
        fixture(packages, root, arch)
        for name in ("rustbox-primitives", "rustbox-archive", "rustbox-accounts"):
            shutil.copy(stage / name, root / "rb")
        for name in "su sudo useradd passwd ssh-keygen ssh nc ping nft ip insmod".split():
            dest = root / "rb" / name
            dest.symlink_to(os.readlink(stage / name))
            if not dest.is_file() or dest.resolve().parent != dest.parent.resolve():
                raise SystemExit(f"invalid staged command {name}")
        shutil.copy(Path(__file__).with_name("nine.sh"), root / "init")
    (root / "init").chmod(0o755)
    names = "".join(f"{f.relative_to(root)}\0" for f in sorted(root.rglob("*")))
    with (work / "image").open("wb") as image:
        sp.run(["cpio", "-0", "-o", "-H", "newc", "-R", "0:0"], cwd=root, input=os.fsencode(names),
               stdout=image, check=True)
    machine, cpu, console = (("virt", "cortex-a72", "ttyAMA0") if arch == "aarch64"
                             else ("q35", "max", "ttyS0"))
    cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", cpu, "-m", "768",
           "-accel", "tcg", "-nic", "none", "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-kernel", "kernel", "-initrd", "image",
           "-append", f"console={console} rdinit=/init panic=1 quiet lsm=landlock {cmdline}"]
    if cpus!=1:
        cmd.extend(["-smp",str(cpus)])
    if record_disk:
        device = "virtio-blk-device" if arch == "aarch64" else "virtio-blk-pci"
        cmd.extend(["-blockdev", "driver=blklogwrites,node-name=disk,file.driver=file,file.filename=disk.raw,"
                    "log.driver=file,log.filename=writes.bin,log-super-update-interval=1",
                    "-device", device + ",drive=disk"])
    if prepare and lan:
        # Private virtual LAN with QEMU's own DHCP responder, no host forwarding.
        cmd[cmd.index("-nic")+1] = "user,model=virtio-net-pci,restrict=on"
        cmd.extend(["-device", "qemu-xhci"])
    password = secrets.token_hex(24).encode()
    other = secrets.token_hex(24).encode()
    marker = b"WAVE_PASS" if prepare else b"NINE_PASS"
    login_sent = 0
    prompts = [(b"New password: ", password), (b"Retype password: ", password)]
    if console_login:
        # A fresh account in the RAM guest only. Never serialize its password.
        prompts.append((b"Password: ", password))
    elif prepare:
        prompts.clear()
    else:
        prompts.extend([prompts[0], (b"Retype password: ", other)])
    with log.open("wb") as serial:
        proc = sp.Popen(cmd, cwd=work, stdin=sp.PIPE, stdout=serial)
        try:
            for _ in range(5*timeout):
                time.sleep(.2)
                status = proc.poll()
                data = log.read_bytes()
                if password in data or other in data:
                    raise SystemExit("guest echoed password")
                if console_login and b"Login incorrect" in data:
                    break
                if prepare and login_sent < data.count(b"login: ") and data.endswith(b"login: "):
                    proc.stdin.write(b"waveuser\n")
                    proc.stdin.flush()
                    login_sent += 1
                if prompts and data.endswith(prompts[0][0]):
                    proc.stdin.write(prompts.pop(0)[1] + b"\n")
                    proc.stdin.flush()
                if until_exit and (b"WAVE_FAIL" in data or b"Kernel panic" in data or status not in (None, 0)):
                    break
                if not prompts and marker in data.splitlines() and (not until_exit or status == 0):
                    print(arch, marker.decode())
                    return
                if status is not None or b"NINE_FAIL" in data or b"WAVE_FAIL" in data or b"Kernel panic" in data:
                    break
            raise SystemExit(f"guest failed, see {log}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait()


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in ("aarch64", "x86_64"):
        raise SystemExit("nine.py ARCH STAGED_USR_BIN ALPINE_PACKAGE_DIR SERIAL_LOG")
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:]))
