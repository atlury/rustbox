"""Run checks against a staged installation using local Alpine guest fixtures."""
from pathlib import Path
import shutil, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture


def run(label, applets, commands):
    stage, packages, logs, reference = map(Path, sys.argv[1:])

    def prepare(root, arch, binaries, pkgs):
        fixture(pkgs, root, arch)
        for name in applets.split():
            src = (binaries / name).resolve(strict=True)
            dest = root / "rb" / src.name
            if not dest.exists():
                shutil.copy(src, dest)
            if name != src.name:
                (root / "rb" / name).symlink_to(src.name)
        (root / "init").write_text("""#!/bin/sh
set -eu
export LC_ALL=C PATH=/rb:/bin
i=0
trap 'echo BAD-$i; echo WAVE_FAIL; exec /bin/busybox sleep 200' EXIT
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs devtmpfs /dev
""" + commands(root, reference) + """
trap - EXIT
echo WAVE_PASS
exec /bin/busybox sleep 200
""")

    for arch in ("aarch64", "x86_64"):
        log = logs / f"{arch}-{label}.log"
        with tempfile.TemporaryDirectory(dir=logs) as tmp:
            boot(Path(tmp), arch, stage / arch / "full/usr/bin", packages / ("virt-"+arch),
                 log, prepare, lan=False)
        result = log.read_text()
        if "WAVE_PASS" not in result or "BAD" in result or "Kernel panic" in result:
            raise SystemExit(result[-1200:])
