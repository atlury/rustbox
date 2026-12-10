#!/usr/bin/env python3
"""Compare repeated operands, directory merges, and creation-failure cleanup."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def run(command, options, layout):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-operands-") as work:
        root = Path(work)
        root.chmod(0o755)
        (root / "a/src").mkdir(parents=True)
        (root / "a/src/first").write_bytes(b"first source\n")
        (root / "out").mkdir()
        (root / "out").chmod(0o777)
        if layout in ("alias", "retry", "retry-backup"):
            (root / "b").symlink_to("a")
        else:
            (root / "b/src").mkdir(parents=True)
            (root / "b/src/second").write_bytes(b"second source\n")
        if layout in ("existing-merge", "retry", "retry-backup"):
            (root / "out/a").mkdir()
            (root / "out/b").mkdir()
            (root / "out/b").chmod(0o777)
            if layout.startswith("retry"):
                (root / "out/a").chmod(0o555)
                if layout == "retry-backup":
                    (root / "out/b/src").write_bytes(b"previous destination\n")
            else:
                (root / "out/src").mkdir()
                (root / "out/src/retained").write_bytes(b"retained\n")
        operands = ["a/src", "a/src" if layout == "duplicate" else "b/src", "out"]
        extra = ["--parents"] if layout in ("alias", "retry", "retry-backup") else []
        kwargs = ({"user": 65534, "group": 65534, "extra_groups": []}
                  if layout.startswith("retry") and os.geteuid() == 0 else {})
        result = subprocess.run(command + options + extra + operands, cwd=root,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        snapshot = []
        for directory, dirs, files in os.walk(root / "out", followlinks=False):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                metadata = path.lstat()
                content = (os.readlink(path) if path.is_symlink() else
                           path.read_bytes() if path.is_file() else None)
                snapshot.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                                 stat.S_IMODE(metadata.st_mode), metadata.st_uid,
                                 metadata.st_gid, content))
        if layout.startswith("retry"):
            (root / "out/a").chmod(0o755)
        return result.returncode, result.stdout, result.stderr, sorted(snapshot)


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-operands-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        for layout in ["merge", "existing-merge", "duplicate", "alias", "retry", "retry-backup"]:
            for options in [["-Rv"], ["-Rvb"], ["-Rv", "--backup=numbered"],
                            ["-RLv"], ["-RHv"], ["-av"], ["-Rnv"],
                            ["-Rfv"], ["-Rv", "--remove-destination"]]:
                expected = run([oracle], options, layout)
                actual = run([candidate, "cp"], options, layout)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} {layout} {options}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
    print(f"GNU cp operands: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
