#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that cut emits complete characters while a pipe writer is still open."""
import os
from pathlib import Path
import select
import subprocess
import sys

binary = Path(sys.argv[1]).resolve()
env = {**os.environ, "LC_ALL": "C.UTF-8"}
for mode in (["-c", "1-"], ["-n", "-b", "1-"]):
    for zero in (False, True):
        delim = b"\0" if zero else b"\n"
        args = [binary, "cut", *mode] + (["-z"] if zero else [])
        p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env)
        try:
            emitted = b"ready" + delim + b"prefix"
            p.stdin.write(emitted + b"\xf0\x9f")
            p.stdin.flush()
            prefix = bytearray()
            while len(prefix) < len(emitted):
                assert select.select([p.stdout], [], [], 5)[0], "cut buffered a complete prefix"
                part = os.read(p.stdout.fileno(), 64)
                assert part
                prefix.extend(part)
            assert prefix == emitted
            out, err = p.communicate(b"\x98\x80" + delim + b"\xe2", timeout=5)
            assert (p.returncode, out, err) == (0, b"\xf0\x9f\x98\x80" + delim + b"\xe2" + delim, b"")
        finally:
            p.kill()
            p.wait()
