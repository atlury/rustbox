#!/usr/bin/env python3
"""Compare duplicate-source warnings, stderr failures, and later operands."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile


def run(command, layout, name, options, error_output):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-warning-") as work:
        root = Path(work)
        (root / "out").mkdir()
        (root / "later").write_bytes(b"later operand\n")
        source = root / name
        if layout.startswith("link-"):
            source.symlink_to("referent")
            source = root / "referent"
        if layout.endswith("directory"):
            source.mkdir()
            (source / "leaf").write_bytes(b"nested source\n")
        else:
            source.write_bytes(b"file source\n")

        def setup():
            if error_output == "closed":
                os.close(2)
            elif error_output in ("full", "readonly"):
                fd = os.open("/dev/full" if error_output == "full" else "/dev/null",
                             os.O_WRONLY if error_output == "full" else os.O_RDONLY)
                os.dup2(fd, 2)
                os.close(fd)
            elif error_output.startswith("pipe-"):
                read_end, write_end = os.pipe()
                os.close(read_end)
                os.dup2(write_end, 2)
                os.close(write_end)
                signal.signal(signal.SIGPIPE, signal.SIG_IGN if error_output == "pipe-ignored"
                              else signal.SIG_DFL)

        invocation = ["cp"] if len(command) == 1 else command
        result = subprocess.run(invocation + options + [name, name, "later", "out"],
                                executable=command[0], cwd=root, stdin=subprocess.DEVNULL,
                                capture_output=True, preexec_fn=setup, timeout=10,
                                env={**os.environ, "LC_ALL": "C", "TERM": "dumb"})
        tree = []
        for directory, dirs, files in os.walk(root / "out", followlinks=False):
            for entry in sorted(dirs + files):
                path = Path(directory) / entry
                metadata = path.lstat()
                value = (os.readlink(path) if path.is_symlink() else
                         path.read_bytes() if path.is_file() else None)
                tree.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), value))
        return result.returncode, result.stdout, result.stderr, sorted(tree)


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    for layout in ["file", "directory", "link-file", "link-directory"]:
        for name in ["source", "quoted'name", "line\nname"]:
            for options in [["-R"], ["-Rv"], ["-RH"], ["-RL"], ["-Rb"]]:
                for error_output in ["capture", "closed", "full", "readonly", "pipe-ignored", "pipe-default"]:
                    expected = run([oracle], layout, name, options, error_output)
                    actual = run([candidate, "cp"], layout, name, options, error_output)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} {layout} {name!r} {options} {error_output}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
    print(f"GNU cp warnings: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
