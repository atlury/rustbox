# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify Linux tar extraction through the installed multicall executable."""

import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

binary = str(Path(sys.argv[1]).resolve())
dirs = [
    ("top/deep/sub", 0o700, 1234000030),
    ("top", 0o710, 1234000000),
    ("top/deep", 0o111, 1234000020),
]
final_dirs = [("top/deep", 0o750, 1234000080), ("top/deep/sub", 0o751, 1234000090)]
file_name = "top/deep/sub/file"
mtime = 1234000001


def add(archive, name, kind, mode, stamp, target=""):
    entry = tarfile.TarInfo(name)
    entry.type = kind
    entry.mode = mode
    entry.mtime = stamp
    entry.uid = os.getuid()
    entry.gid = os.getgid()
    entry.linkname = target
    data = b"bytes" if kind == tarfile.REGTYPE else b""
    entry.size = len(data)
    archive.addfile(entry, io.BytesIO(data))


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    source = root / "input.tar"
    with tarfile.open(source, "w", format=tarfile.USTAR_FORMAT) as archive:
        for path, mode, stamp in dirs:
            add(archive, path, tarfile.DIRTYPE, mode, stamp)
        add(archive, file_name, tarfile.REGTYPE, 0o644, mtime)
        add(archive, "top/deep/sub/alias", tarfile.LNKTYPE, 0o644, mtime, file_name)
        add(archive, "top/deep/symlink", tarfile.SYMTYPE, 0o777, mtime + 1, "sub/file")
        for path, mode, stamp in final_dirs:
            add(archive, path, tarfile.DIRTYPE, mode, stamp)

    for preserve in (True, False):
        dest = root / str(preserve)
        dest.mkdir()
        args = ["-xpf"] if preserve else ["--no-same-permissions", "-xf"]
        run = subprocess.run([binary, "tar", *args, source], cwd=dest, capture_output=True, umask=0o077)
        assert (run.returncode, run.stdout, run.stderr) == (0, b"", b""), run.stderr
        leaf = dest / file_name
        assert leaf.read_bytes() == b"bytes"
        assert (dest / "top/deep/sub/alias").stat().st_ino == leaf.stat().st_ino
        link = dest / "top/deep/symlink"
        assert os.readlink(link) == "sub/file"
        assert link.lstat().st_mtime_ns == (mtime + 1) * 10**9
        for path, mode, stamp in [dirs[1], *final_dirs, (file_name, 0o644, mtime)]:
            info = (dest / path).stat()
            expected_mode = mode if preserve else mode & ~0o077
            assert stat.S_IMODE(info.st_mode) == expected_mode, (path, oct(info.st_mode))
            assert info.st_mtime_ns == stamp * 10**9, (path, info.st_mtime_ns)

    if os.geteuid() == 0:
        # The static executable can stream archive members without a mounted procfs.
        jail = root / "jail"
        jail.mkdir(mode=0o755)
        shutil.copy2(binary, jail / "rustbox")
        shutil.copy2(source, jail / "input.tar")

        def enter_jail():
            os.chroot(jail)
            os.chdir("/")
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)

        run = subprocess.run(
            ["/rustbox", "tar", "-xOf", "/input.tar", file_name],
            preexec_fn=enter_jail, capture_output=True,
        )
        assert (run.returncode, run.stdout, run.stderr) == (0, b"bytes", b""), run.stderr
