#!/usr/bin/env python3
"""Compare finite copies with closed descriptors and interactive stream errors."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import itertools
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, options, closed=(), existing=False, input_kind="pipe",
        full_error=False, multiple=False):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-stdio-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"source data\n")
        (root / "second").write_bytes(b"second data\n")
        (root / "out").mkdir()
        if existing:
            (root / "out/source").write_bytes(b"previous data\n")
        response = root / "response"
        response.write_bytes(b"y\nunused response\n")

        def setup():
            # Run only in the child, after subprocess installed its pipes.
            if input_kind != "pipe":
                source = {"directory": work, "empty": "/dev/null",
                          "file": str(response)}[input_kind]
                descriptor = os.open(source, os.O_RDONLY)
                os.dup2(descriptor, 0)
                os.close(descriptor)
            if full_error:
                descriptor = os.open("/dev/full", os.O_WRONLY)
                os.dup2(descriptor, 2)
                os.close(descriptor)
            for descriptor in closed:
                os.close(descriptor)

        invocation = ["cp"] if len(command) == 1 else command
        operands = ["source", "second", "out"] if multiple else ["source", "out/source"]
        result = subprocess.run(invocation + options + operands, executable=command[0],
                                cwd=root, input=b"y\n", capture_output=True, timeout=10,
                                preexec_fn=setup, env={**os.environ, "LC_ALL": "C"})
        tree = [(path.name, path.stat().st_mode & 0o7777, path.read_bytes())
                for path in sorted((root / "out").iterdir())]
        return result.returncode, result.stdout, result.stderr, tree


def seekable_input(command, response, debug):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-stdio-offset-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"source data\n")
        (root / "target").write_bytes(b"previous data\n")
        (root / "response").write_bytes(response)
        invocation = ["cp"] if len(command) == 1 else command
        options = ["-i", "--debug"] if debug else ["-i"]
        with (root / "response").open("rb", buffering=0) as stream:
            result = subprocess.run(invocation + options + ["source", "target"],
                                    executable=command[0], cwd=root, stdin=stream,
                                    capture_output=True, timeout=10,
                                    env={**os.environ, "LC_ALL": "C"})
            unread = stream.read()
        return result.returncode, result.stdout, result.stderr, (root / "target").read_bytes(), unread


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    cases = []
    for count in range(4):
        for closed in itertools.combinations(range(3), count):
            for options in [[], ["-v"], ["--debug"], ["-i"], ["-iv"], ["-fv"]]:
                for existing in [False, True]:
                    cases.append(dict(options=options, closed=closed, existing=existing))
    for input_kind in ["directory", "empty", "file"]:
        for options in [["-i"], ["-iv"], ["-i", "--debug"]]:
            for full_error in [False, True]:
                for multiple in [False, True]:
                    cases.append(dict(options=options, existing=True, input_kind=input_kind,
                                      full_error=full_error, multiple=multiple))
    for closed in [(0,), (2,), (0, 2)]:
        cases.append(dict(options=["-iv"], existing=True, closed=closed, multiple=True))
    passed = failed = 0
    for case in cases:
        expected = run([oracle], **case)
        actual = run([candidate, "cp"], **case)
        ok = expected == actual
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {case}")
        if not ok:
            print("GNU:", expected)
            print("Rbox:", actual)
    for response in [b"y\nunused response\n", b"n\nunused response\n", b"y"]:
        for debug in [False, True]:
            expected = seekable_input([oracle], response, debug)
            actual = seekable_input([candidate, "cp"], response, debug)
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} seekable input {response!r} debug={debug}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
    print(f"GNU cp stdio: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
