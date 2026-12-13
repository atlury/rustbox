"""Trace permissions for implied parents before and after explicit tar records."""
from io import BytesIO
import os
from pathlib import Path
from stat import S_IMODE
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

if not __debug__:
    sys.exit("enable assertions")
binary = Path(sys.argv[1]).absolute()
paths = ["implicit", "implicit/sub", "implicit/sub/data", "early", "late", "early/item", "late/item"]
src = BytesIO()
with tarfile.open(fileobj=src, mode="w") as archive:
    for name, directory in [("implicit/sub/data", False), ("early", True), ("early/item", False),
                            ("late/item", False), ("late", True)]:
        item = tarfile.TarInfo(name)
        item.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
        item.mode = 0o757 if directory else 0o666
        archive.addfile(item)


def run(exe, mask):
    with TemporaryDirectory(dir=Path.cwd()) as tmp:
        subprocess.run([exe, "-xpf", "-"], input=src.getvalue(), cwd=tmp, umask=mask, check=True)
        return [S_IMODE((Path(tmp) / p).stat().st_mode) for p in paths]


for mask in range(64):
    result = run(binary, mask)
    expected = run("/usr/bin/tar", mask)
    assert result == expected, (mask, result, expected)
    print(mask, *result)
