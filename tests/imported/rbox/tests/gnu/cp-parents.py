#!/usr/bin/env python3
"""Compare GNU parent metadata, including links and ordinary-user failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import stat
import shutil
import subprocess
import tempfile


def run(command, options, layout, ordinary, recursive=False):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-parents-") as work:
        root = Path(work)
        root.chmod(0o755)
        (root / "src/sub/deep").mkdir(parents=True)
        (root / "src/sub/deep/file").write_bytes(b"parent metadata\n")
        (root / "out").mkdir()
        if layout == "link":
            (root / "target").mkdir()
            (root / "out/src").symlink_to("../target")
        elif layout == "partial":
            (root / "out/src/sub").mkdir(parents=True)
        elif layout == "file":
            (root / "out/src").write_bytes(b"existing parent file\n")
        paths = ["src", "src/sub", "src/sub/deep", "src/sub/deep/file",
                 "out/src", "out/src/sub", "out/src/sub/deep",
                 "out/src/sub/deep/file", "target"]
        for name in ["out", "out/src", "out/src/sub", "target"]:
            path = root / name
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o777)
        for name in paths:
            path = root / name
            if path.exists() or path.is_symlink():
                if os.geteuid() == 0 and not ordinary:
                    os.chown(path, 123 if name.startswith("src") else 456, 789,
                             follow_symlinks=False)
                os.utime(path, ns=(946684800123456789, 978307200987654321),
                         follow_symlinks=False)
        kwargs = {"user": 65534, "group": 65534, "extra_groups": []} if ordinary else {}
        arguments = (["-R", "--copy-contents", "--keep-directory-symlink", *options, "src", "out"]
                     if recursive else ["--parents", *options, "src/sub/deep/file", "out"])
        result = subprocess.run(command + arguments,
                                cwd=root, capture_output=True, timeout=15,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        snapshot = []
        for name in paths[4:]:
            path = root / name
            try:
                metadata = path.lstat()
            except (FileNotFoundError, NotADirectoryError):
                continue
            # Preserve exact historical timestamps; newly created or modified
            # entries have invocation-dependent current timestamps.
            times = tuple(value if value < 1200000000000000000 else "current"
                          for value in (metadata.st_atime_ns, metadata.st_mtime_ns))
            snapshot.append((name, stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
                             metadata.st_uid, metadata.st_gid, times,
                             os.readlink(path) if path.is_symlink() else None))
        return result.returncode, result.stdout, result.stderr, snapshot


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    executable_dir = tempfile.TemporaryDirectory(prefix="rbox-cp-parents-bin-")
    os.chmod(executable_dir.name, 0o755)
    candidate = str(Path(executable_dir.name) / "rbox")
    shutil.copyfile(original, candidate)
    os.chmod(candidate, 0o755)
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    profiles = [False, True] if os.geteuid() == 0 else [False]
    for ordinary in profiles:
        for layout in ["link", "partial", "file"]:
            for options in [[], ["-p"], ["--preserve=all"], ["--preserve=ownership"],
                            ["--preserve=mode"], ["--preserve=timestamps"]]:
                expected = run([oracle], options, layout, ordinary)
                actual = run([candidate, "cp"], options, layout, ordinary)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} {layout} {options}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
    print(f"GNU cp parents: {passed} pass, {failed} fail")
    executable_dir.cleanup()
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
