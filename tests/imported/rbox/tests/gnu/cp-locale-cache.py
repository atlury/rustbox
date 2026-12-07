#!/usr/bin/env python3
"""Check successive localized prompts and optional single archive-open evidence."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, language, responses, trace=False):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-locale-cache-") as work:
        root = Path(work)
        (root / "out").mkdir()
        names = ["first", "second", "third"]
        for name in names:
            (root / name).write_bytes(b"new " + name.encode())
            (root / "out" / name).write_bytes(b"old " + name.encode())
        environment = {**os.environ, "LC_ALL": language, "LANGUAGE": "C", "TERM": "dumb"}
        environment.pop("LOCPATH", None)
        environment.pop("POSIXLY_CORRECT", None)
        invocation = ["cp"] if len(command) == 1 else command
        options = ["-i", "--debug", *names, "out"]
        if trace:
            result = subprocess.run(["strace", "-qq", "-e", "trace=open,openat", "-o", str(root / "trace"),
                                     *command, *options], cwd=root, input=responses,
                                    capture_output=True, timeout=15, env=environment)
            archive_opens = (root / "trace").read_text().count('"/usr/lib/locale/locale-archive"')
        else:
            result = subprocess.run(invocation + options, executable=command[0], cwd=root,
                                    input=responses, capture_output=True, timeout=15, env=environment)
            archive_opens = None
        return (result.returncode, result.stdout, result.stderr,
                [(root / "out" / name).read_bytes() for name in names]), archive_opens


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-archive", action="store_true",
                        help="require one GNU archive open in the musl candidate per invocation")
    options = parser.parse_args()
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    cases = [("fr_FR.UTF-8", b"oui\nn\n+\n"), ("sv_SE.UTF-8", b"ja\nn\n1\n"),
             ("ja_JP.UTF-8", "はい\nn\nＹ\n".encode())]
    passed = 0
    for language, responses in cases:
        expected, _ = run([oracle], language, responses)
        actual, opens = run([candidate, "cp"], language, responses, options.trace_archive)
        ok = expected == actual and (not options.trace_archive or opens == 1)
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} {language}: archive opens={opens}")
        if not ok:
            print("GNU:", expected)
            print("Rbox:", actual)
    print(f"GNU cp locale cache: {passed} pass, {len(cases) - passed} fail")
    return passed != len(cases)


if __name__ == "__main__":
    raise SystemExit(main())
