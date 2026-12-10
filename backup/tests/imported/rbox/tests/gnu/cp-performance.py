#!/usr/bin/env python3
"""Measure bounded warm-cache copies, verifying bytes, modes, and link values."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    commands = {"gnu": [oracle], "rbox": [candidate, "cp"]}
    report = {}
    with tempfile.TemporaryDirectory(prefix="rbox-cp-performance-") as work:
        root = Path(work)
        block = bytes(range(256)) * 128
        for fixture, count, blocks in [("256-files-8MiB", 256, 1), ("one-file-32MiB", 1, 1024),
                                        ("256-symlinks", 256, 0)]:
            source = root / fixture
            source.mkdir()
            for index in range(count):
                path = source / str(index)
                if blocks == 0:
                    path.symlink_to("target/" + str(index))
                    continue
                with path.open("wb") as output:
                    for _ in range(blocks):
                        output.write(block)
                path.chmod(0o640)
            samples = {"gnu": [], "rbox": []}
            for iteration in range(6):  # one warmup, then five measurements
                for name in (["gnu", "rbox"] if iteration % 2 == 0 else ["rbox", "gnu"]):
                    destination = root / "destination"
                    start = time.perf_counter_ns()
                    result = subprocess.run(commands[name] + ["-R", "--reflink=never", str(source), str(destination)],
                                            capture_output=True, timeout=30,
                                            env={**os.environ, "LC_ALL": "C"})
                    duration = (time.perf_counter_ns() - start) / 1000000
                    assert result.returncode == 0 and not result.stdout and not result.stderr, result
                    assert len(list(destination.iterdir())) == count
                    for index in range(count):
                        path = destination / str(index)
                        if blocks == 0:
                            assert path.is_symlink() and os.readlink(path) == "target/" + str(index)
                            assert path.lstat().st_mode & 0o7777 == 0o777
                            continue
                        assert path.stat().st_mode & 0o7777 == 0o640
                        with path.open("rb") as copied:
                            for _ in range(blocks):
                                assert copied.read(len(block)) == block
                            assert copied.read(1) == b""
                    shutil.rmtree(destination)
                    if iteration:
                        samples[name].append(duration)
            report[fixture] = {name: {"median_ms": statistics.median(values), "samples_ms": values}
                               for name, values in samples.items()}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
