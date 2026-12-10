# SPDX-License-Identifier: GPL-3.0-or-later
"""Check findmnt sibling ordering, filtered ancestors and flat submount order."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
rows = [
    (10, 0, "/", "tmpfs"),
    (24, 12, "/a/z", "tmpfs"),
    (12, 10, "/a", "ext4"),
    (11, 10, "/b", "ext4"),
    (17, 12, "/a/d", "ext4"),
    (12, 10, "/c", "tmpfs"),
    (90, 90, "/self", "tmpfs"),
]
cases = [
    ([], "/\n|-/b\n|-/a\n| |-/a/d\n| `-/a/z\n`-/c\n/self\n"),
    (["-R", "--id", "12"], "/a\n|-/a/d\n`-/a/z\n/c\n"),
    (["-t", "ext4"], "/b\n/a\n`-/a/d\n"),
    (["-l", "-R", "--id", "12"], "/a\n/a/d\n/a/z\n/c\n"),
    (["-R", "--id", "222"], ""),
    (["-f", "-t", "ext4"], "/a\n"),
    (["-f", "-R"], "/\n"),
    (["-R", "-Q", "ID == 17"], "/a/d\n"),
    (["-f", "-R", "-M", "/a", "-Q", "ID == 17"], "/a/d\n"),
    (["-f", "-R", "-M", "/a", "-Q", 'FSTYPE == "tmpfs"'], "/a/z\n"),
    (["-f", "-R", "--id", "12"], "/a\n|-/a/d\n`-/a/z\n"),
    (["-f", "-l", "-R", "--id", "12"], "/a\n/a/d\n/a/z\n"),
]
with tempfile.TemporaryDirectory() as directory:
    table = Path(directory, "mountinfo")
    table.write_text("".join(f"{i} {parent} 0:1 / {target} rw - {fs} dev rw\n"
                             for i, parent, target, fs in rows))
    for options, expected in cases:
        result = subprocess.run([binary, "findmnt", "--tab-file", table, "-ano", "TARGET", *options],
                                capture_output=True)
        assert (result.returncode, result.stdout, result.stderr) == (
            0 if expected else 1, expected.encode(), b""
        ), (options, result)

    for options, status in [(["-R"], 0), (["-R", "-l"], 1), (["-R", "-M", "/a"], 0),
                            (["-R", "-M", "/absent"], 1)]:
        result = subprocess.run([binary, "findmnt", "-F", table, "-o", "TARGET", "-Q", "ID == 222", *options],
                                capture_output=True)
        assert (result.returncode, result.stdout, result.stderr) == (status, b"", b""), (options, result)

    for target, status in [("/a", 0), ("/absent", 1)]:
        result = subprocess.run([binary, "findmnt", "-F", table, "-RJ", "-M", target, "-Q", "ID == 222"],
                                capture_output=True)
        assert (result.returncode, result.stderr) == (status, b"")
        if status == 0:
            assert json.loads(result.stdout) == {"filesystems": []}
        else:
            assert not result.stdout

    fstab = Path(directory, "fstab")
    fstab.write_text("dev /a ext4 rw 0 0\n")
    result = subprocess.run([binary, "findmnt", "-s", "--tree", "-F", fstab, "-Q", 'TARGET == "/absent"'],
                            capture_output=True)
    assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"")

    # Only the leaf is visible when the intermediate filesystems are filtered.
    depth = 4096
    table.write_text("".join(
        f"{i} {i - 1} 0:1 / /m{i} rw - {'ext4' if i == depth else 'tmpfs'} dev rw\n"
        for i in range(1, depth + 1)
    ))
    result = subprocess.run([binary, "findmnt", "--tab-file", table, "-ano", "TARGET", "-t", "ext4"],
                            capture_output=True)
    assert (result.returncode, result.stdout, result.stderr) == (0, f"/m{depth}\n".encode(), b"")
