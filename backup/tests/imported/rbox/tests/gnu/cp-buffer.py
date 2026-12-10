#!/usr/bin/env python3
"""Verify actual copy read sizes, buffer alignment, and sequential advice."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def run(command, sparse):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-buffer-") as work:
        root = Path(work)
        payload = b"x" * (1048576 + 31)
        (root / "source").write_bytes(payload)
        result = subprocess.run(
            ["strace", "-o", "trace", "-e", "trace=open,openat,read,close,fadvise64",
             "-e", "raw=read", *command, "--reflink=never", f"--sparse={sparse}", "source", "out"],
            cwd=root, capture_output=True, timeout=15, env={**os.environ, "LC_ALL": "C"})
        fd = None
        reads = []
        aligned = True
        advised = False
        for line in (root / "trace").read_text().splitlines():
            opened = re.match(r'(?:openat\([^,]+, |open\()"source", .*\)\s+= (\d+)$', line)
            if opened:
                fd = int(opened[1])
            if fd is None:
                continue
            match = re.match(r'read\((0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+)\)\s+= (0x[0-9a-f]+|0)$', line)
            if match and int(match[1], 16) == fd:
                reads.append((int(match[3], 16), int(match[4], 16)))
                aligned &= int(match[2], 16) % os.sysconf("SC_PAGESIZE") == 0
            if line.startswith(f"fadvise64({fd}, 0, 0, POSIX_FADV_SEQUENTIAL)"):
                advised = True
            if re.match(rf"close\({fd}\)\s+=", line):
                fd = None
        return (result.returncode, result.stdout, result.stderr, reads, aligned, advised,
                (root / "out").read_bytes() == payload if (root / "out").exists() else False)


def main():
    if shutil.which("strace") is None:
        print("SKIP cp buffer: requires strace")
        return 77
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = 0
    for sparse in ["never", "always"]:
        expected = run([oracle], sparse)
        actual = run([candidate, "cp"], sparse)
        ok = (expected == actual and actual[0] == 0 and actual[4] and actual[5] and actual[6]
              and actual[3] == [(262144, 262144)] * 4 + [(262144, 31), (262144, 0)])
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} sparse={sparse}")
        if not ok:
            print("GNU:", expected)
            print("Rbox:", actual)
    print(f"GNU cp buffer: {passed} pass, {2 - passed} fail")
    return passed != 2


if __name__ == "__main__":
    raise SystemExit(main())
