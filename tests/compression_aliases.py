#!/usr/bin/env python3
"""Verify codec and display-alias limits through the Linux multicall executable."""
import random
import subprocess
import sys
from pathlib import Path

ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def check(binary):
    # A small deterministic round trip between the display alias and codec ratio limits.
    data = random.Random(24).randbytes(2048) * 600
    for codec, alias in [("gzip", "zcat"), ("bzip2", "bzcat"), ("xz", "xzcat"),
                         ("lz4", "lz4cat"), ("zstd", "zstdcat")]:
        encoded = subprocess.check_output([binary, codec, "-c"], input=data, env=ENV)
        assert 100 * len(encoded) < len(data) < 1000 * len(encoded), codec
        assert subprocess.check_output([binary, codec, "-dc"], input=encoded, env=ENV) == data
        limited = subprocess.run([binary, alias, "-dc"], input=encoded, capture_output=True, env=ENV)
        assert limited.returncode and not limited.stdout and b"ratio" in limited.stderr, alias
        if alias == "xzcat":
            for options in (["-fdc"], ["-ft"]):
                forced = subprocess.run([binary, alias, *options], input=encoded, capture_output=True, env=ENV)
                assert forced.returncode and not forced.stdout and b"ratio" in forced.stderr
    plain = b"version=1\n"
    assert subprocess.check_output([binary, "zstdcat"], input=plain, env=ENV) == plain
    damaged = subprocess.check_output([binary, "zstd", "-c"], input=plain, env=ENV)[:-1]
    truncated = subprocess.run([binary, "zstdcat"], input=damaged, capture_output=True, env=ENV)
    assert truncated.returncode and not truncated.stdout


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
