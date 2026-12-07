#!/usr/bin/env python3
"""Compare directory replacement and traversal against pinned GNU cp."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def run(command, options, layout):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-recursive-") as work:
        root = Path(work)
        root.chmod(0o755)
        (root / "src/sub").mkdir(parents=True)
        (root / "src/sub/file").write_bytes(b"nested source\n")
        (root / "out").mkdir(mode=0o777)
        (root / "out").chmod(0o777)
        (root / "target").mkdir()
        (root / "target/retained").write_bytes(b"target data\n")
        if layout in ("file", "directory", "link", "dangling"):
            (root / "out/src").mkdir()
            if layout == "file":
                (root / "out/src/sub").write_bytes(b"old destination\n")
            elif layout == "directory":
                (root / "out/src/sub").mkdir()
                (root / "out/src/sub/retained").write_bytes(b"retained child\n")
            else:
                (root / "out/src/sub").symlink_to("../../target" if layout == "link" else "missing")
        elif layout == "source-link":
            (root / "src/link").symlink_to("sub")
        elif layout == "cycle":
            (root / "src/sub/parent").symlink_to("..")
        elif layout == "unreadable":
            (root / "src/sub").chmod(0)
        for name in ["src", "src/sub", "src/sub/file"]:
            os.utime(root / name, ns=(946684800123456789, 978307200987654321))
        kwargs = {"user": 65534, "group": 65534, "extra_groups": []} if layout == "unreadable" else {}
        result = subprocess.run(command + options + ["src", "out"], cwd=root,
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=15,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        snapshot = []
        for base in ["out", "target"]:
            for directory, dirs, files in os.walk(root / base, followlinks=False):
                for name in sorted(dirs + files):
                    path = Path(directory) / name
                    metadata = path.lstat()
                    content = (os.readlink(path) if path.is_symlink() else
                               path.read_bytes() if path.is_file() else None)
                    snapshot.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                                     stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid,
                                     content))
        # Restore readability for cleanup when run by an ordinary user.
        (root / "src/sub").chmod(0o755)
        return result.returncode, result.stdout, result.stderr, sorted(snapshot)


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-recursive-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        layouts = ["file", "directory", "link", "dangling", "source-link", "cycle"]
        if os.geteuid() == 0:
            layouts.append("unreadable")
        for layout in layouts:
            for options in [["-Rv"], ["-Rvb"], ["-Rv", "--remove-destination"],
                            ["-RLv"], ["-RHv"], ["-RLv", "--keep-directory-symlink"],
                            ["-av"], ["-Rnv"]]:
                expected = run([oracle], options, layout)
                actual = run([candidate, "cp"], options, layout)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} {layout} {options}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
    print(f"GNU cp recursive: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
