#!/usr/bin/env python3
"""Compare bounded deep trees with restricted candidate stack/descriptors."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import resource
import stat
import subprocess
import tempfile


TIMES = (946684800123456789, 978307200987654321)


def fixture(root, depth, component):
    (root / "src").mkdir()
    fd = os.open(root / "src", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for _ in range(depth):
            os.mkdir(component, dir_fd=fd)
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.utime(fd, ns=TIMES)
            os.fchmod(fd, 0o555)
            os.close(fd)
            fd = child
        leaf = os.open("file", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640, dir_fd=fd)
        try:
            os.write(leaf, b"deep copy data\n")
            os.utime(leaf, ns=TIMES)
        finally:
            os.close(leaf)
        os.utime(fd, ns=TIMES)
        os.fchmod(fd, 0o555)
    finally:
        os.close(fd)


def snapshot(path, make_writable=False):
    if not path.exists():
        return []
    pending = [(os.open(path, os.O_RDONLY | os.O_DIRECTORY), ".")]
    result = []
    while pending:
        fd, relative = pending.pop()
        try:
            metadata = os.fstat(fd)
            times = tuple(t if t < 1200000000000000000 else "current"
                          for t in (metadata.st_atime_ns, metadata.st_mtime_ns))
            result.append((relative, stat.S_IMODE(metadata.st_mode), times, None))
            if make_writable:
                os.fchmod(fd, 0o755)
            for name in sorted(os.listdir(fd), reverse=True):
                metadata = os.stat(name, dir_fd=fd, follow_symlinks=False)
                child_name = relative + "/" + name
                if stat.S_ISDIR(metadata.st_mode):
                    pending.append((os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                            dir_fd=fd), child_name))
                else:
                    assert stat.S_ISREG(metadata.st_mode)
                    times = tuple(t if t < 1200000000000000000 else "current"
                                  for t in (metadata.st_atime_ns, metadata.st_mtime_ns))
                    leaf = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        data = os.read(leaf, 4096)
                    finally:
                        os.close(leaf)
                    result.append((child_name, stat.S_IMODE(metadata.st_mode), times, data))
        finally:
            os.close(fd)
    return sorted(result)


def restrict_candidate():
    resource.setrlimit(resource.RLIMIT_STACK, (256 * 1024, resource.getrlimit(resource.RLIMIT_STACK)[1]))
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))


def run(command, depth, component, options, spelling, restricted):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-depth-") as work:
        root = Path(work)
        fixture(root, depth, component)
        try:
            result = subprocess.run(command + options + [spelling, "out"], cwd=root,
                                    capture_output=True, timeout=20,
                                    preexec_fn=restrict_candidate if restricted else None,
                                    env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"})
            return result.returncode, result.stdout, result.stderr, snapshot(root / "out")
        finally:
            # Permit ordinary-user cleanup, using directory descriptors so
            # fixture names longer than PATH_MAX can also be removed.
            snapshot(root / "src", make_writable=True)
            snapshot(root / "out", make_writable=True)


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    cases = [("deep-default", 180, "d", ["-R"], "src"),
             ("deep-preserve", 180, "d", ["-Rp"], "src"),
             ("trailing-separators", 8, "d", ["-Rvp"], "src///"),
             ("long-names-physical", 80, "x" * 64, ["-Rp"], "src"),
             ("long-names-logical", 80, "x" * 64, ["-RLp"], "src")]
    passed = 0
    for name, depth, component, options, spelling in cases:
        expected = run([oracle], depth, component, options, spelling, False)
        actual = run([candidate, "cp"], depth, component, options, spelling, True)
        ok = expected == actual and actual[0] >= 0
        if not name.startswith("long-names"):
            ok &= actual[0] == 0
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} {name}: GNU={expected[0]} Rbox={actual[0]}")
        if not ok:
            print("GNU output lengths/tail:", len(expected[1]), len(expected[2]), expected[2][-150:])
            print("Rbox output lengths/tail:", len(actual[1]), len(actual[2]), actual[2][-150:])
            print("Snapshot entry counts:", len(expected[3]), len(actual[3]))
    print(f"GNU cp depth: {passed} pass, {len(cases) - passed} fail")
    return passed != len(cases)


if __name__ == "__main__":
    raise SystemExit(main())
