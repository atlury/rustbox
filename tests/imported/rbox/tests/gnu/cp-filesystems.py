#!/usr/bin/env python3
"""Compare cp -x using disposable directories on two existing filesystems."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import stat
import subprocess
import tempfile


def run(command, options, existing):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-fs-") as work, \
         tempfile.TemporaryDirectory(prefix="rbox-cp-fs-", dir="/dev/shm") as foreign:
        root = Path(work)
        other = Path(foreign)
        (root / "src").mkdir()
        (root / "src/local").write_bytes(b"local source\n")
        (other / "file").write_bytes(b"foreign source\n")
        other.chmod(0o1775)
        (root / "src/foreign").symlink_to(other)
        (root / "out").mkdir()
        if existing:
            (root / "out/src/foreign").mkdir(parents=True)
            (root / "out/src/foreign").chmod(0o700)
            (root / "out/src/foreign/retained").write_bytes(b"existing destination\n")
        for path in [root / "src", root / "src/local", other, other / "file"]:
            os.utime(path, ns=(946684800123456789, 978307200987654321))
        result = subprocess.run(command + options + ["src", "out"], cwd=root,
                                capture_output=True, timeout=15,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"})
        snapshot = []
        for directory, dirs, files in os.walk(root / "out"):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                metadata = path.lstat()
                snapshot.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                                 stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid,
                                 path.read_bytes() if path.is_file() else None))
        return result.returncode, result.stdout, result.stderr, sorted(snapshot)


def main():
    if not Path("/dev/shm").is_dir() or os.stat(tempfile.gettempdir()).st_dev == os.stat("/dev/shm").st_dev:
        print("SKIP cp filesystems: requires writable /dev/shm on another filesystem")
        return 77
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    for existing in [False, True]:
        for options in [["-RLv"], ["-RLvx"], ["-RLvxp"], ["-RLvx", "--preserve=ownership"],
                        ["-RLvx", "--preserve=mode"], ["-RLvx", "--no-preserve=mode"]]:
            expected = run([oracle], options, existing)
            actual = run([candidate, "cp"], options, existing)
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} existing={existing} {options}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
    print(f"GNU cp filesystems: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
