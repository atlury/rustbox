"""Offline WPA2 association. Usage: wifi.py ARCH STAGED_USR_BIN PROVIDER_CACHE WIFI_CACHE LOG"""
import gzip
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zlib

from provider import HERE, overlay, providers

# Dependencies of the pinned hwsim module, packet sockets and WPA2 ciphers.
MODULES = ("virtio_ring", "virtio", "rfkill", "cfg80211", "libarc4", "mac80211", "af_packet",
           "mrp", "8021q", "crypto_null", "ctr", "cmac", "ccm", "gcm", "mac80211_hwsim")


def prepare(work, arch, stage, cache, radio):
    files = {"busybox": {"bin/busybox": "bin/busybox"},
             "hostapd": {"usr/sbin/hostapd": "sbin/hostapd", "usr/bin/hostapd_cli": "sbin/hostapd_cli"},
             "linux-lts": {"boot/vmlinuz-lts": "kernel",
                           **{f"lib/modules/*/{m}.ko.gz": f"mods/{m}.ko" for m in MODULES}}}
    entries = providers.build(arch, radio, HERE / "wifi.sha256", files, {"bin/sh": "busybox"})
    kernel = entries.pop("kernel")
    if arch == "aarch64":
        kernel = zlib.decompress(kernel[int.from_bytes(kernel[8:12], "little"):], 31)
    (work / "kernel").write_bytes(kernel)
    for name in MODULES:
        path = f"mods/{name}.ko"
        entries[path] = gzip.decompress(entries[path])
    root = work / "guest"
    for name in ("dev", "proc", "sys", "etc", "run", "tmp", "rb"):
        (root / name).mkdir(parents=True)
    providers.install(overlay(arch, cache, ["wifi"]), root)
    providers.install(entries, root)
    (root / "modules").write_text(" ".join(MODULES))
    for binary, aliases in (("rustbox-primitives", ("mcookie", "unshare", "nsenter")),
                            ("rustbox-archive", ("insmod",))):
        shutil.copy(stage / binary, root / "rb")
        for link in aliases:
            if (stage / link).readlink() != Path(binary):
                raise SystemExit("missing staged " + link)
            (root / "rb" / link).symlink_to(binary)
    shutil.copy(HERE / "wifi.sh", root / "init")
    (root / "init").chmod(0o755)
    names = "".join(f"{p.relative_to(root)}\n" for p in sorted(root.rglob("*")))
    with (work / "image").open("wb") as image:
        subprocess.run(["cpio", "-o", "-H", "newc", "-R", "0:0"], input=names.encode(),
                       cwd=root, stdout=image, check=True)


def boot(work, arch, stage, cache, radio, log):
    prepare(work, arch, stage, cache, radio)
    machine, console = ("virt", "ttyAMA0") if arch == "aarch64" else ("q35", "ttyS0")
    cmd = ["qemu-system-" + arch, "-machine", machine, "-cpu", "max", "-accel", "tcg",
           "-m", "768", "-nic", "none", "-display", "none", "-monitor", "none",
           "-serial", "stdio", "-no-reboot", "-kernel", "kernel", "-initrd", "image",
           "-append", f"console={console} rdinit=/init panic=1 quiet lsm=landlock rb_wifi=1"]
    with log.open("wb") as serial:
        proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=serial)
        try:
            for _ in range(600):
                time.sleep(.2)
                data = log.read_bytes()
                if b"WIFI_ASSOC_PASS" in data.splitlines():
                    print(arch, "WIFI_ASSOC_PASS")
                    return
                if proc.poll() is not None or b"WIFI_FAIL" in data or b"Kernel panic" in data:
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
