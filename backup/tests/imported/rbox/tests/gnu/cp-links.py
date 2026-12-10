#!/usr/bin/env python3
"""Compare link replacement and inode relationships with pinned GNU cp."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def run(command, options, layout, ordinary=False, response=b"y\ny\n"):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-links-") as work:
        root = Path(work)
        root.chmod(0o755)
        (root / "a").write_bytes(b"source data\n")
        os.link(root / "a", root / "b")
        if ordinary and layout != "source-permission":
            os.chown(root / "a", 65534, 65534)
        (root / "a").chmod(0o644)
        (root / "out").mkdir()
        (root / "out").chmod(0o777)
        (root / "referent").write_bytes(b"destination referent\n")
        if layout != "new" and not layout.startswith("relative:"):
            for name in ["a", "b"]:
                target = root / "out" / name
                if layout == "symlinks":
                    target.symlink_to("../referent")
                elif layout == "same-inode":
                    os.link(root / "a", target)
                else:
                    target.write_bytes(b"old " + name.encode() + b"\n")
        if layout == "directory-permission":
            (root / "out").chmod(0o555)
        sources, destination = [str(root / "a"), str(root / "b")], "out"
        if layout.startswith("relative:"):
            (root / "alias").symlink_to(".")
            (root / "...").mkdir()
            (root / "space dir").mkdir()
            sources, destination = ["a"], layout.split(":", 1)[1]
        kwargs = ({"user": 65534, "group": 65534, "extra_groups": []} if ordinary else {})
        invocation = ["cp"] if len(command) == 1 else command
        result = subprocess.run(invocation + options + sources + [destination], executable=command[0], cwd=root,
                                input=response, capture_output=True, timeout=10,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        paths = sorted(Path(directory) / name
                       for directory, dirs, files in os.walk(root, followlinks=False)
                       for name in dirs + files)
        snapshot, identities = [], {}
        for path in paths:
            metadata = path.lstat()
            identity = (metadata.st_dev, metadata.st_ino)
            group = identities.setdefault(identity, str(path.relative_to(root)))
            content = (os.readlink(path).replace(work, "$ROOT") if path.is_symlink() else
                       path.read_bytes() if path.is_file() else None)
            snapshot.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid,
                             group, content))
        (root / "out").chmod(0o755)
        return (result.returncode, result.stdout.replace(os.fsencode(work), b"$ROOT"),
                result.stderr.replace(os.fsencode(work), b"$ROOT"), snapshot)


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-links-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        profiles = [False, True] if os.geteuid() == 0 else [False]
        for ordinary in profiles:
            for layout in ["new", "files", "symlinks", "same-inode",
                           "directory-permission", "source-permission"]:
                for options in [["-lv"], ["-lfv"], ["-liv"], ["-lvb"],
                                ["-sv"], ["-sfv"], ["-siv"], ["-svb"],
                                ["-av"], ["-av", "--attributes-only"],
                                ["-svL", "--preserve=links"], ["-svP", "--preserve=links"],
                                ["-slv", "--preserve=links"], ["-lv", "--preserve=links"],
                                ["-lfiv"], ["-sfiv"], ["-liv", "--remove-destination"]]:
                    expected = run([oracle], options, layout, ordinary)
                    actual = run([candidate, "cp"], options, layout, ordinary)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} {layout} {options}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
        for response in [b"n\ny\n", b" y\ny\n", b"\ny\n", b"Y\nn\n", b"yes\nYES\n",
                         b"\0y\ny\n", b"y\0n\nn\n", b"", b"y"]:
            expected = run([oracle], ["-liv"], "files", response=response)
            actual = run([candidate, "cp"], ["-liv"], "files", response=response)
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} response={response!r}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
        for destination in ["copy", "./copy", "out/../copy", "alias/copy", "out/copy",
                            ".../copy", "space dir/copy", "missing/copy"]:
            expected = run([oracle], ["-sv"], "relative:" + destination)
            actual = run([candidate, "cp"], ["-sv"], "relative:" + destination)
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} relative destination={destination!r}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
    print(f"GNU cp links: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
