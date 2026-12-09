# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise diff's directory reads as an unprivileged Linux user."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


binary = Path(sys.argv[1]).resolve()
credentials = {"user": 65534, "group": 65534, "extra_groups": ()} if os.geteuid() == 0 else {}


def check(args, status=0, output=b"", denied=()):
    expected = b"".join(b"diff: " + path + b": Permission denied\n" for path in denied)
    proc = subprocess.run(
        [binary, "diff", *args], cwd=root, env={"LC_ALL": "C"},
        capture_output=True, **credentials,
    )
    assert (proc.returncode, proc.stdout, proc.stderr) == (status, output, expected), (
        args, proc.returncode, proc.stdout, proc.stderr, expected,
    )


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    root.chmod(0o755)
    left, right = root / "left", root / "right"
    left.mkdir()
    right.mkdir()
    (right / "visible").touch()
    blocked = b"blocked-\xff"
    first, second = left / os.fsdecode(blocked), right / os.fsdecode(blocked)
    first.mkdir()
    second.mkdir()
    alias = root / "alias"
    alias.symlink_to(first)
    first.chmod(0)
    second.chmod(0)
    try:
        p, q = b"left/" + blocked, b"right/" + blocked
        for flags in ([], ["-r"], ["-rq"], ["-rs"], ["-rN"]):
            check([*flags, p, q], 2, denied=(p, q))
            check([*flags, q, p], 2, denied=(q, p))
            check([*flags, p, "right"], 2, denied=(p,))
            check([*flags, "right", p], 2, denied=(p,))
            check([*flags, p, "alias"])
        check(["-r", "left", "right"], 2, b"Only in right: visible\n", (p, q))
        (right / "visible").unlink()
        second.chmod(0o755)
        second.rmdir()
        second.symlink_to(first)
        for flags in ([], ["-rs"]):
            check([*flags, "left", "right"])
        (right / "new").mkdir()
        (right / "new" / "empty").touch()
        check(["-rN", "left", "right"])
    finally:
        first.chmod(0o755)
        if not second.is_symlink():
            second.chmod(0o755)
