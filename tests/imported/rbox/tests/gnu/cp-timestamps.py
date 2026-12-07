#!/usr/bin/env python3
"""Compare cp's preserved nanosecond timestamps before reading destinations."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile


def main():
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    tree = ["out/src", "out/src/sub", "out/src/sub/file"]
    cases = [
        ("file-preserve", ["-p", "--reflink=never", "src/sub/file", "out"], ["out/file"]),
        ("file-times", ["--preserve=timestamps", "--reflink=never", "src/sub/file", "out"], ["out/file"]),
        ("file-attributes", ["-p", "--attributes-only", "src/sub/file", "out"], ["out/file"]),
        ("recursive-preserve", ["-Rp", "--reflink=never", "src", "out"], tree),
        ("recursive-times", ["-R", "--preserve=timestamps", "src", "out"], tree),
        ("recursive-archive", ["-a", "src", "out"], tree),
        ("parents-preserve", ["-p", "--parents", "src/sub/file", "out"], tree),
        ("parents-times", ["--preserve=timestamps", "--parents", "src/sub/file", "out"], tree),
        ("parents-existing", ["-a", "--parents", "src/sub/file", "out"], tree),
        ("parents-failure", ["-p", "--parents", "src/sub/missing", "out"], tree[:2]),
        ("physical-link", ["-a", "link", "out"], ["out/link"]),
        ("followed-link", ["-Lp", "--reflink=never", "link", "out"], ["out/link"]),
        ("create-symbolic-link", ["-sp", "src/sub/file", "made-link"], ["made-link"]),
        ("create-hard-link", ["-lp", "src/sub/file", "out"], ["out/file"]),
    ]
    passed = 0
    for name, arguments, paths in cases:
        results = []
        for command in ([str(oracle)], [str(candidate), "cp"]):
            with tempfile.TemporaryDirectory(prefix="rbox-cp-timestamps-") as work:
                root = Path(work)
                (root / "src/sub").mkdir(parents=True)
                (root / "src/sub/file").write_bytes(b"timestamp data\n" * 8192)
                (root / "link").symlink_to("src/sub/file")
                (root / "out").mkdir()
                if name == "parents-existing":
                    (root / "out/src/sub").mkdir(parents=True)
                    (root / "out/src/sub/file").write_bytes(b"old destination")
                    for path in tree[:2]:
                        os.utime(root / path, ns=(1000000000111222333, 1100000000444555666))
                for path in ["src", "src/sub", "src/sub/file", "link"]:
                    os.utime(root / path, ns=(946684800123456789, 978307200987654321),
                             follow_symlinks=False)
                result = subprocess.run(command + arguments, cwd=root, capture_output=True,
                                        env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"},
                                        timeout=15)
                timestamps = []
                # Stat explicit names: directory iteration and file reads would
                # themselves change access times before they could be checked.
                for path in paths:
                    st = (root / path).lstat()
                    timestamps.append((path, st.st_atime_ns, st.st_mtime_ns))
                results.append((result.returncode, result.stdout, result.stderr, timestamps))
        ok = results[0] == results[1]
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} {name}")
        if not ok:
            print("GNU:", results[0])
            print("Rbox:", results[1])
    print(f"GNU cp timestamps: {passed} pass, {len(cases) - passed} fail")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
