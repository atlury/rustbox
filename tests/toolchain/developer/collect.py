"""Read the products of a stopped developer guest or isolated builder."""
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile


def products(arch, run, output, *, from_archive=False):
    machine = {"aarch64": 183, "x86_64": 62}[arch]
    log = (run / "serial.log").read_text()
    if from_archive:
        kernel = "KBUILD_PRODUCTS_PASS" in log
    else:
        assert f"DEVELOPER_PASS {arch}-" in log and "DEVELOPER_FAIL" not in log
        assert "Unmount helper completed" in log and "reboot: Power down" in log
        kernel = "KERNEL_BUILD" in log
    if kernel:
        device, length, name = "kernel", 64, "kernel-out.tar.gz"
        assert "KBUILD_PRODUCTS_PASS" in log and "KBUILD_PASS " in log
        base = "lib/modules/6.12.0"
        modules = ("drivers/block/brd", "drivers/net/dummy", "fs/fat/fat", "fs/fat/vfat", "fs/fat/msdos")
        indexes = ("alias", "builtin", "builtin.modinfo", "dep", "order", "softdep", "symbols")
        names = {"kernel", "config"} | {f"{base}/kernel/{m}.ko" for m in modules}
        names.update(f"{base}/modules.{index}" for index in indexes)
    else:
        device, length, name = "math", 16, "math.tar.gz"
        assert re.findall(r"^MATH_INSTALLED (.+)$", log, re.M) == ["gmp-6.3.0", "mpfr-4.1.0", "mpc-1.2.1"]
        names = {f"lib/{arch}-linux-gnu/{x}" for x in ("libgmp.so.10", "libmpfr.so.6", "libmpc.so.3")}
    size, = re.findall(rf"^{device.upper()}_PASS ([0-9]+)$", log, re.M)
    digest, = re.findall(rf"^([a-f0-9]{{64}})  {re.escape(name)}$", log, re.M)
    assert 0 < int(size) < length << 20
    if from_archive:
        data = (run / name).read_bytes()
        assert len(data) == int(size)
    else:
        disk = (run / (device + ".raw")).read_bytes()
        assert len(disk) == length << 20 and not any(disk[int(size):])
        data = disk[:int(size)]
    assert hashlib.sha256(data).hexdigest() == digest
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for item in tar:
            if item.isdir():
                continue
            path = item.name.removeprefix("./")
            assert item.isfile() and path in names and path not in files, path
            blob = tar.extractfile(item).read()
            if not kernel or path.endswith(".ko"):
                assert blob[:6] == b"\x7fELF\x02\x01"
                assert int.from_bytes(blob[16:18], "little") == (1 if kernel else 3)
                assert int.from_bytes(blob[18:20], "little") == machine
            files[path] = blob
    assert files.keys() == names, files.keys() ^ names
    if kernel:
        image = "arm64/boot/Image" if arch == "aarch64" else "x86/boot/bzImage"
        checks = {"kernel": "obj/arch/" + image, "config": "obj/.config"}
        checks.update({p: "root/" + p for p in names if p.endswith((".ko", "modules.dep"))})
        for path, source in checks.items():
            assert f"{hashlib.sha256(files[path]).hexdigest()}  {source}" in log.splitlines(), path
    output.mkdir()
    (output / name).write_bytes(data)
    for path, blob in sorted(files.items()):
        (output / path).parent.mkdir(parents=True, exist_ok=True)
        (output / path).write_bytes(blob)
        print(hashlib.sha256(blob).hexdigest(), path, sep="  ")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("enable Python assertions")
    arch, run, output, *args = sys.argv[1:]
    assert args in ([], ["--archive"])
    products(arch, Path(run), Path(output), from_archive=bool(args))
