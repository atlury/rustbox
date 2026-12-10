#!/usr/bin/env python3
"""Compare physical symlink creation, metadata, and remembered-link state."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def run(command, options, layout, ordinary=False, source_kind="file-link"):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-symlinks-") as work:
        root = Path(work)
        root.chmod(0o755)
        if source_kind == "directory-link":
            (root / "referent").mkdir()
        elif source_kind != "dangling-link":
            (root / "referent").write_bytes(b"referent data\n")
        link_value = "component/" * 200 if source_kind == "long-link" else "referent"
        if source_kind == "regular":
            (root / "source").write_bytes(b"regular source\n")
        else:
            (root / "source").symlink_to(link_value)
        os.link(root / "source", root / "second", follow_symlinks=False)
        assert (root / "second").is_symlink() == (source_kind != "regular")
        if os.geteuid() == 0:
            os.chown(root / "source", 123, 65534, follow_symlinks=False)
        os.utime(root / "source", ns=(1000000000111222333, 1100000000444555666), follow_symlinks=False)
        (root / "out").mkdir()
        (root / "out").chmod(0o555 if layout == "readonly" else 0o777)
        if layout in ("file", "same-link", "different-link", "directory"):
            path = root / "out/source"
            if layout == "file":
                path.write_bytes(b"old destination\n")
            elif layout == "directory":
                path.mkdir()
            else:
                path.symlink_to(link_value if layout == "same-link" else "different")
            os.utime(path, ns=(946684800123456789, 978307200987654321), follow_symlinks=False)
        kwargs = ({"user": 65534, "group": 0, "extra_groups": [65534]} if ordinary else {})
        invocation = ["cp"] if len(command) == 1 else command
        result = subprocess.run(invocation + options + [str(root / "source"), str(root / "second"), "out"],
                                executable=command[0], cwd=root, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        snapshot, groups = [], {}
        for path in sorted((root / "out").iterdir()):
            metadata = path.lstat()
            group = groups.setdefault((metadata.st_dev, metadata.st_ino), path.name)
            times = tuple(value if value < 1200000000000000000 else "current"
                          for value in (metadata.st_atime_ns, metadata.st_mtime_ns))
            content = (os.readlink(path).replace(work, "$ROOT") if path.is_symlink() else
                       path.read_bytes() if path.is_file() else None)
            snapshot.append((path.name, stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
                             metadata.st_uid, metadata.st_gid, times, group, content))
        (root / "out").chmod(0o755)
        return (result.returncode, result.stdout.replace(os.fsencode(work), b"$ROOT"),
                result.stderr.replace(os.fsencode(work), b"$ROOT"), snapshot)


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-symlinks-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        profiles = [False, True] if os.geteuid() == 0 else [False]
        for ordinary in profiles:
            for layout in ["new", "file", "same-link", "different-link", "directory", "readonly"]:
                for options in [["-Pv"], ["-Pfv"], ["-Pvb"], ["-av"], ["-av", "--attributes-only"],
                                ["-Puv", "--attributes-only"],
                                ["-Puv", "--attributes-only", "--preserve=timestamps,links"],
                                ["-Pufv", "--attributes-only", "--preserve=timestamps,links"],
                                ["-Pv", "--preserve=ownership"],
                                ["-Psv", "--preserve=ownership"], ["-Psv", "--preserve=all"]]:
                    for source_kind in ["file-link", "directory-link", "dangling-link", "regular"]:
                        expected = run([oracle], options, layout, ordinary, source_kind)
                        actual = run([candidate, "cp"], options, layout, ordinary, source_kind)
                        ok = expected == actual
                        passed += ok
                        failed += not ok
                        print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} {layout} {source_kind} {options}")
                        if not ok:
                            print("GNU:", expected)
                            print("Rbox:", actual)
        for ordinary in profiles:
            for layout in ["new", "same-link"]:
                options = ["-Puv", "--attributes-only", "--preserve=timestamps,links"]
                expected = run([oracle], options, layout, ordinary, "long-link")
                actual = run([candidate, "cp"], options, layout, ordinary, "long-link")
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} long target ordinary={ordinary} {layout}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
    print(f"GNU cp symlinks: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
