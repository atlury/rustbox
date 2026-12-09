# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the public dd stream and file descriptor contract on Linux."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
payload = bytes(range(256)) * 513 + b"\x00\xff\n"
env = dict(os.environ, LC_ALL="C")


def dd(*args, **io):
    return subprocess.run(
        [binary, "dd", *args, "status=none"], stderr=subprocess.PIPE, env=env, **io
    )


with tempfile.TemporaryDirectory() as tmp:
    original = Path(tmp, "source")
    copy = Path(tmp, "copy")
    original.write_bytes(payload)
    for args, expected in [
        ([], payload),
        (["ibs=7", "obs=519", "iflag=fullblock"], payload),
        (["bs=3", "count=5", "skip=2"], payload[6:21]),
        (["bs=1", "count=0"], b""),
    ]:
        r = dd(*args, input=payload, stdout=subprocess.PIPE)
        assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), (args, r.stderr)
    with copy.open("wb") as output:
        r = dd(f"if={original}", stdout=output)
    assert r.returncode == 0 and copy.read_bytes() == payload, r.stderr
    with original.open("rb") as source:
        r = dd(f"of={copy}", stdin=source)
    assert r.returncode == 0 and copy.read_bytes() == payload, r.stderr
    with open("/dev/full", "wb", buffering=0) as full:
        r = dd(input=b"x", stdout=full)
    assert r.returncode != 0 and b"No space left on device" in r.stderr, r.stderr
