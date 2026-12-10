#!/usr/bin/env python3
"""Compare special-entry creation, replacement, and metadata with GNU cp."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import socket
import shutil
import stat
import subprocess
import tempfile


def create(path, kind):
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "socket":
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(path))
    elif kind == "device":
        os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(1, 3))
    else:
        # An unregistered device number exercises node metadata only.
        # The comparison never opens a device node for data transfer.
        os.mknod(path, stat.S_IFBLK | 0o600, os.makedev(0, 0))


def run(command, options, kind, existing, ordinary=False):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-special-") as work:
        root = Path(work)
        root.chmod(0o755)
        create(root / "source", kind)
        if os.geteuid() == 0:
            os.chown(root / "source", 123, 456)
        (root / "source").chmod(0o6751)
        os.utime(root / "source", ns=(946684800123456789, 978307200987654321))
        (root / "out").mkdir()
        (root / "out").chmod(0o777)
        if existing == "file":
            (root / "out/source").write_bytes(b"old destination\n")
        elif existing == "same-kind":
            create(root / "out/source", kind)
        kwargs = {"user": 65534, "group": 65534, "extra_groups": []} if ordinary else {}
        result = subprocess.run(command + options + ["source", "out"], cwd=root,
                                capture_output=True, timeout=10,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"}, **kwargs)
        snapshot = []
        for path in sorted((root / "out").iterdir()):
            metadata = path.lstat()
            times = tuple(value if value < 1200000000000000000 else "current"
                          for value in (metadata.st_atime_ns, metadata.st_mtime_ns))
            snapshot.append((path.name, stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
                             metadata.st_uid, metadata.st_gid, metadata.st_rdev, times,
                             path.read_bytes() if stat.S_ISREG(metadata.st_mode) else None))
        return result.returncode, result.stdout, result.stderr, snapshot


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    binaries = tempfile.TemporaryDirectory(prefix="rbox-cp-special-bin-")
    os.chmod(binaries.name, 0o755)
    candidate = str(Path(binaries.name) / "rbox")
    shutil.copyfile(original, candidate)
    os.chmod(candidate, 0o755)
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    kinds = ["fifo", "socket"]
    with tempfile.TemporaryDirectory(prefix="rbox-cp-mknod-probe-") as work:
        for kind in ["device", "block"]:
            try:
                create(Path(work) / kind, kind)
            except PermissionError:
                print(f"SKIP {kind} profile: mknod permission unavailable")
            else:
                kinds.append(kind)
    passed = failed = 0
    profiles = [False, True] if os.geteuid() == 0 else [False]
    for ordinary in profiles:
        for kind in kinds:
            for existing in ["absent", "file", "same-kind"]:
                for options in [["-Rv"], ["-RLv"], ["-Rfv"], ["-RLfv"], ["-av"],
                                ["-Rv", "--preserve=ownership"], ["-Rv", "--no-preserve=mode"],
                                ["-Rv", "--preserve=all"], ["-RLv", "--backup=numbered"],
                                ["-Rv", "--remove-destination"], ["-RLv", "--remove-destination"],
                                ["-Rv", "--attributes-only"],
                                ["-Rv", "--preserve=ownership", "--no-preserve=mode"]]:
                    expected = run([oracle], options, kind, existing, ordinary)
                    actual = run([candidate, "cp"], options, kind, existing, ordinary)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} {kind} {existing} {options}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
    # /dev/null provides a finite, non-regular input for copy-as-regular and
    # debug paths; no FIFO reader or writer process is needed.
    for options in [["--debug"], ["-p", "--debug"],
                    ["-R", "--copy-contents", "--debug"], ["--debug", "--sparse=always"]]:
        results = []
        for command in [[oracle], [candidate, "cp"]]:
            with tempfile.TemporaryDirectory(prefix="rbox-cp-special-input-") as work:
                result = subprocess.run(command + options + ["/dev/null", "out"], cwd=work,
                                        capture_output=True, timeout=10,
                                        env={**os.environ, "LC_ALL": "C"})
                target = Path(work) / "out"
                results.append((result.returncode, result.stdout, result.stderr,
                                stat.S_IMODE(target.stat().st_mode), target.read_bytes()))
        ok = results[0] == results[1]
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} non-regular input {options}")
        if not ok:
            print("GNU:", results[0])
            print("Rbox:", results[1])
    print(f"GNU cp special entries: {passed} pass, {failed} fail")
    binaries.cleanup()
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
