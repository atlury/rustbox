"""Round-trip the signed optional overlay against a copy of a real core installation."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from nine import fixture, boot


def prepare(root, arch, stage, packages):
    fixture(packages, root, arch)
    shutil.copytree(stage, root / "profile", symlinks=True)
    shutil.copy(zpk, root / "usr/bin/zpk")
    subprocess.run([sys.executable, HERE.parent / "packages.py", root / "packages",
                    arch, archive], check=True)
    shutil.copy(HERE / "transaction.sh", root / "init")


if __name__ == "__main__":
    arch, stage, packages, zpk, archive, log = sys.argv[1:]
    with tempfile.TemporaryDirectory() as work:
        boot(Path(work), arch, Path(stage), Path(packages), Path(log), prepare, lan=False)
