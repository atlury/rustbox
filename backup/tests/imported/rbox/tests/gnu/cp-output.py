#!/usr/bin/env python3
"""Compare bounded output failures and the copies completed before reporting them."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import threading


def run(command, layout, output, input_error=False, term="dumb"):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-output-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"source data\n")
        (root / "second").write_bytes(b"second data\n")
        (root / "out").mkdir()
        (root / "dir/sub").mkdir(parents=True)
        (root / "dir/sub/file").write_bytes(b"nested data\n")
        arguments = ["-v", "source", "out/target"]
        if layout in ("existing", "backup", "remove", "skip", "interactive"):
            (root / "out/target").write_bytes(b"old data\n")
            options = {"existing": ["--debug"], "backup": ["-bv"],
                       "remove": ["-v", "--remove-destination"],
                       "skip": ["--debug", "--update=none"],
                       "interactive": ["-i", "--debug"]}[layout]
            arguments = options + ["source", "out/target"]
        elif layout == "directory":
            arguments = ["-Rv", "dir", "out"]
        elif layout == "parents":
            arguments = ["-v", "--parents", "dir/sub/file", "out"]
        elif layout == "links":
            os.link(root / "source", root / "hard")
            (root / "out/source").write_bytes(b"old first\n")
            (root / "out/hard").write_bytes(b"old second\n")
            arguments = ["-av", "source", "hard", "out"]
        elif layout == "unbackup":
            (root / "out/target").write_bytes(b"old data\n")
            arguments = ["-sbv", "dir/sub/file", "out/target"]
        elif layout == "multiple":
            arguments = ["-v", "missing", "source", "second", "out"]
        elif layout == "force":
            (root / "out/target").symlink_to("target")
            arguments = ["-fv", "source", "out/target"]
        elif layout == "large":
            for index in range(256):
                (root / "dir" / ("file-" + str(index))).write_bytes(b"leaf\n")
            arguments = ["-Rv", "dir", "out"]
        elif layout in ("help", "version", "invalid"):
            arguments = [{"help": "--help", "version": "--version",
                          "invalid": "--invalid-option"}[layout]]

        def setup():
            if output == "closed":
                os.close(1)
            elif output in ("full", "readonly"):
                fd = os.open("/dev/full" if output == "full" else "/dev/null",
                             os.O_WRONLY if output == "full" else os.O_RDONLY)
                os.dup2(fd, 1)
                os.close(fd)
            elif output.startswith("pipe"):
                read_end, write_end = os.pipe()
                os.close(read_end)
                os.dup2(write_end, 1)
                os.close(write_end)
                signal.signal(signal.SIGPIPE, signal.SIG_IGN if output == "pipe-ignored" else signal.SIG_DFL)
            if input_error:
                os.close(0)

        invocation = ["cp"] if len(command) == 1 else command
        terminal = os.openpty() if output == "terminal" else None
        chunks = []
        def drain_terminal():
            while True:
                try:
                    data = os.read(terminal[0], 4096)
                except OSError:
                    break  # Linux PTY returns EIO after the last slave closes.
                if not data:
                    break
                chunks.append(data)
        if terminal:
            reader = threading.Thread(target=drain_terminal)
            reader.start()
        environment = {**os.environ, "LC_ALL": "C"}
        if term is None:
            environment.pop("TERM", None)
        else:
            environment["TERM"] = term
        result = subprocess.run(invocation + arguments, executable=command[0], cwd=root,
                                input=b"n\n", stdout=terminal[1] if terminal else subprocess.PIPE,
                                stderr=subprocess.PIPE, preexec_fn=setup,
                                timeout=10, env=environment)
        if terminal:
            os.close(terminal[1])
            reader.join(timeout=5)
            assert not reader.is_alive(), "terminal reader did not finish"
            os.close(terminal[0])
        tree = []
        for directory, dirs, files in os.walk(root / "out"):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                metadata = path.lstat()
                value = (os.readlink(path) if path.is_symlink() else
                         path.read_bytes() if path.is_file() else None)
                tree.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), value))
        return result.returncode, b"".join(chunks) if terminal else result.stdout, result.stderr, sorted(tree)


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    for layout in ["new", "existing", "backup", "remove", "skip", "interactive", "directory",
                   "parents", "links", "unbackup", "multiple", "force", "large",
                   "help", "version", "invalid"]:
        for output in ["capture", "terminal", "closed", "full", "readonly", "pipe-ignored", "pipe-default"]:
            for input_error in ([False, True] if layout == "interactive" else [False]):
                expected = run([oracle], layout, output, input_error)
                actual = run([candidate, "cp"], layout, output, input_error)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} {layout} {output} input_error={input_error}")
                if not ok:
                    print("GNU:", expected[:3], "entries:", len(expected[3]))
                    print("Rbox:", actual[:3], "entries:", len(actual[3]))
    print(f"GNU cp output: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
