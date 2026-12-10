# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the permissions requested by the public mktemp applet."""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    invalid = subprocess.run([binary, "mktemp", "--suffix=.o", "prefixXX"], cwd=tmp,
                             env={**os.environ, "LC_ALL": "C"}, capture_output=True)
    assert (invalid.returncode, invalid.stdout, invalid.stderr) == (
        1, b"", b"mktemp: too few X's in template 'prefixXX'\n")
    assert not os.listdir(tmp)
    template = os.fsencode(tmp) + b"/private-\xff-XXXXXXXX"
    for mask in (0o000, 0o022, 0o077, 0o200, 0o777):
        for flags, kind, permissions in [
            ([], stat.S_ISREG, 0o600),
            (["-d"], stat.S_ISDIR, 0o700),
        ]:
            run = subprocess.run([binary, "mktemp", *flags, template], umask=mask, capture_output=True)
            assert (run.returncode, run.stderr) == (0, b""), run.stderr
            path = run.stdout.removesuffix(b"\n")
            assert path.startswith(template[:-8]) and len(path) == len(template)
            info = os.lstat(path)
            assert kind(info.st_mode)
            assert stat.S_IMODE(info.st_mode) == permissions & ~mask, (mask, flags, oct(info.st_mode))

    shared = os.fsencode(tmp) + b"/shared-XXX"

    def create(_):
        result = subprocess.run([binary, "mktemp", shared], umask=0, capture_output=True, check=True)
        assert not result.stderr
        path = result.stdout.removesuffix(b"\n")
        assert path.startswith(shared[:-3]) and len(path) == len(shared)
        info = os.lstat(path)
        assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
        return path, info.st_ino

    with ThreadPoolExecutor(max_workers=8) as workers:
        created = list(workers.map(create, range(64)))
    assert len({path for path, _ in created}) == len({inode for _, inode in created}) == 64
