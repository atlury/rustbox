# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the public dd stream and file descriptor contract on Linux."""

import os
from pathlib import Path
import signal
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

    for sync in ("fsync", "fdatasync"):
        with copy.open("wb") as output:
            r = dd(f"conv={sync}", input=payload, stdout=output)
        assert r.returncode == 0 and copy.read_bytes() == payload, r.stderr
    copy.write_bytes(b"prefix")
    with copy.open("r+b") as output:
        r = dd("oflag=append", input=b"!", stdout=output)
    assert r.returncode == 0 and copy.read_bytes() == b"prefix!", r.stderr
    with copy.open("wb") as output:
        r = dd("bs=1", "seek=3", input=b"x", stdout=output)
    assert r.returncode == 0 and copy.read_bytes() == b"\x00\x00\x00x", r.stderr
    with original.open("rb") as source:
        source.seek(7)
        r = dd("bs=1", "skip=3", "count=5", stdin=source, stdout=subprocess.PIPE)
        assert r.returncode == 0 and r.stdout == payload[10:15] and source.tell() == 15
    r = dd("iflag=directory", input=b"x", stdout=subprocess.PIPE)
    assert r.returncode != 0 and b"Not a directory" in r.stderr, r.stderr

    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb", buffering=0) as output:
        r = dd(input=b"broken pipe", stdout=output)
    assert r.returncode == -signal.SIGPIPE, (r.returncode, r.stderr)

    # Python ignores SIGPIPE. Keep that setting across exec for this invocation.
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb", buffering=0) as output:
        r = dd(input=b"broken pipe", stdout=output, restore_signals=False)
    assert r.returncode == 1 and b"Broken pipe" in r.stderr, (r.returncode, r.stderr)
