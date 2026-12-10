# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Bison's grammar byte limit through regular files and pipes."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
grammar = b"%%\nstart: 'x';\n"
overflow = (1, b"", b"bison: input exceeds resource budget\n")

with tempfile.TemporaryDirectory() as tmp:
    source = Path(tmp, "input.y")
    for limit in (len(grammar), 16383, 16384, 16385):
        env = {**os.environ, "LC_ALL": "C", "RUSTBOX_MAX_ITEM_BYTES": str(limit)}
        for size in (limit, limit + 1):
            data = grammar.ljust(size, b" ")
            source.write_bytes(data)
            for path in (source, "-"):
                result = subprocess.run([binary, "bison", "-fsyntax-only", path], cwd=tmp,
                                        input=data if path == "-" else b"", env=env,
                                        capture_output=True, timeout=15)
                expect = (0, b"", b"") if size == limit else overflow
                assert (result.returncode, result.stdout, result.stderr) == expect, (limit, path, result)

    # An over-limit producer can keep the pipe open indefinitely.
    env["RUSTBOX_MAX_ITEM_BYTES"] = str(len(grammar))
    source.write_bytes(grammar + b"extra bytes")
    with source.open("rb", buffering=0) as stream:
        result = subprocess.run([binary, "bison", "-"], cwd=tmp, env=env,
                                stdin=stream, capture_output=True, timeout=15)
        assert (result.returncode, result.stdout, result.stderr) == overflow
        assert stream.tell() == len(grammar) + 1
    proc = subprocess.Popen([binary, "bison", "-"], cwd=tmp, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(grammar + b" ")
        proc.stdin.flush()
        assert proc.wait(timeout=5) == 1
        assert (proc.returncode, proc.stdout.read(), proc.stderr.read()) == overflow
        assert list(Path(tmp).iterdir()) == [source]
    finally:
        proc.kill()
        proc.communicate()
