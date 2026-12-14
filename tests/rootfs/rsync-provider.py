"""Boot rsync interop with trusted local Alpine packages in a disposable VM.

Run python3 rsync-provider.py ARCH STAGED_USR_BIN ALPINE_PACKAGE_DIR LOG.
In addition to nine.py's package files, supply the extra .apks below, all
from Alpine 3.22 main for ARCH. No package scripts run on the host.
"""
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
from nine import boot, fixture


def prepare(root, arch, stage, packages):
    fixture(packages, root, arch)
    shutil.copy(stage / "rustbox-primitives", root / "rb")
    (root / "rb/rsync").symlink_to("rustbox-primitives")
    (root / "usr/libexec").mkdir()
    inputs = {"rsync": "rsync", "acl-libs": "libacl.so.1", "libidn2": "libidn2.so.0",
              "libunistring": "libunistring.so.5", "libxxhash": "libxxhash.so.0",
              "lz4-libs": "liblz4.so.1", "popt": "libpopt.so.0", "zstd-libs": "libzstd.so.1"}
    for pkg, name in inputs.items():
        with tarfile.open(packages / (pkg + ".apk"), "r:gz", ignore_zeros=True) as archive:
            first = "usr/bin/" if pkg == "rsync" else "usr/lib/"
            src = next(entry for entry in archive if entry.isfile() and
                       (entry.name == first + name or entry.name.startswith(first + name + ".")))
            out = root / ("usr/libexec" if pkg == "rsync" else "usr/lib") / name
            out.write_bytes(archive.extractfile(src).read())
            out.chmod(0o755)
    shutil.copy(Path(__file__).with_suffix(".sh"), root / "init")


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in ("aarch64", "x86_64"):
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), sys.argv[1], *map(Path, sys.argv[2:]), prepare)
