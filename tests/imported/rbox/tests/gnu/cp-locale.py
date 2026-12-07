#!/usr/bin/env python3
"""Compare locale-dependent interactive decisions while keeping messages English."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import locale
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, language, response, debug, posix, overrides=None):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-locale-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"new data\n")
        (root / "target").write_bytes(b"old data\n")
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("LC_") and key not in ("LOCPATH", "GCONV_PATH")}
        environment.update(LC_ALL=language, LANG="C", LANGUAGE="C", TERM="dumb")
        environment.pop("POSIXLY_CORRECT", None)
        if posix:
            environment["POSIXLY_CORRECT"] = "1"
        for key, value in (overrides or {}).items():
            if value is None:
                environment.pop(key, None)
            else:
                environment[key] = value
        invocation = ["cp"] if len(command) == 1 else command
        options = ["-i", "--debug"] if debug else ["-i"]
        result = subprocess.run(invocation + options + ["source", "target"],
                                executable=command[0], cwd=root, input=response,
                                capture_output=True, timeout=10, env=environment)
        return result.returncode, result.stdout, result.stderr, (root / "target").read_bytes()


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    languages = os.environ.get("RBOX_CP_TEST_LOCALES",
                               "C:C.UTF-8:en_US.UTF-8:fr_FR.UTF-8:sv_SE.UTF-8:ja_JP.UTF-8").split(":")
    for language in languages:
        try:
            locale.setlocale(locale.LC_ALL, language)
        except locale.Error:
            print(f"SKIP cp locale: required oracle locale {language!r} unavailable")
            return 77
    locale.setlocale(locale.LC_ALL, "C")
    responses = [b"", b"\n", b"y\n", b"Y\n", b"n\n", b"yes\0ignored\n", b"\0y\n",
                 b" oui\n", b"oui\n", b"OUI\n", b"ja\n", b"JA\n", b"1\n", b"+\n",
                 b"0\n", b"-\n", "はい\n".encode(), "ハイ\n".encode(),
                 "ｙ\n".encode(), "Ｙ\n".encode(), "は\n".encode(), b"y",
                 b"y\xff\n", b"y\xe2\x82\n", b"\xffy\n", b"n\xff\n",
                 b"1\xff\n", b"+\xed\xa0\x80\n", "はい".encode() + b"\xff\n", b"y\0\xff\n"]
    passed = failed = 0
    for language in languages:
        for response in responses:
            for debug in [False, True]:
                for posix in [False, True]:
                    expected = run([oracle], language, response, debug, posix)
                    actual = run([candidate, "cp"], language, response, debug, posix)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} {language} {response!r} debug={debug} posix={posix}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
    print(f"GNU cp locale: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
