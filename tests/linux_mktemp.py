# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the permissions requested by the public mktemp applet."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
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
