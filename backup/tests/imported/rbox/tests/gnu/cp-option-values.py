#!/usr/bin/env python3
"""Compare cp option-value diagnostics and backup environment precedence."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile


def run(binary, arguments, overrides, copy=False):
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("LC_") and key not in
                   ("LOCPATH", "GCONV_PATH", "POSIXLY_CORRECT", "VERSION_CONTROL", "SIMPLE_BACKUP_SUFFIX")}
    environment.update(LANG="C", LANGUAGE="C", TERM="dumb")
    environment.update(overrides)
    with tempfile.TemporaryDirectory(prefix="rbox-cp-option-") as work:
        root = Path(work)
        if copy:
            (root / "src").write_bytes(b"new contents")
            (root / "dst").write_bytes(b"old contents")
            arguments = arguments + [b"src", b"dst"]
        invocation = [b"cp"] if binary.name == "cp" else [os.fsencode(binary), b"cp"]
        result = subprocess.run(invocation + arguments, executable=binary,
                                cwd=root, env=environment, capture_output=True, timeout=10)
        tree = {path.name: path.read_bytes() for path in root.iterdir()}
        return result.returncode, result.stdout, result.stderr, tree


def main():
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    profiles = [(name, {"LC_ALL": name}) for name in
                ["C", "C.UTF-8", "en_US.UTF-8", "fr_FR.UTF-8", "sv_SE.ISO-8859-1",
                 "french", "rbox_missing.UTF-8"]]
    profiles += [("invalid-time", {"LANG": "C.UTF-8", "LC_TIME": "rbox_missing"}),
                 ("ctype-C-messages-French", {"LANG": "C", "LC_MESSAGES": "fr_FR.UTF-8"}),
                 ("ctype-French-messages-C", {"LANG": "C", "LC_CTYPE": "fr_FR.UTF-8"})]
    values = [b"", b"a", b"n", b"no", b"t", b"auto", b"all", b"none", b"mode,",
              b"bad", b"a'b", b'a"b', b"a\\b", b"a\n", b"a\t", b"x\x01", b"x\x7f",
              b"x\xe9", b"x\xc3\xa9\xfftail", b"x\xe2\x82", b"x\xc2\x85"]
    values += [value.encode() for value in ["café", "‘value’", "x\u200b", "x\u2028",
                                          "x\ufeff", "x\ufdd0", "x\U0001faea"]]
    options = [b"--preserve", b"--no-preserve", b"--sparse", b"--reflink", b"--update", b"--backup"]
    passed = failed = 0

    def compare(label, arguments, environment, copy=False):
        nonlocal passed, failed
        expected = run(oracle, arguments, environment, copy)
        actual = run(candidate, arguments, environment, copy)
        ok = expected == actual
        passed += ok
        failed += not ok
        if not ok:
            print(f"FAIL {label} {arguments!r} {environment!r}\nGNU: {expected!r}\nRbox: {actual!r}")

    for profile, environment in profiles:
        before = failed
        for option in options:
            for value in values:
                compare(profile, [option + b"=" + value], environment)
        for version in ["", "n", "bad", "simple", "numbered", "café", "‘value’"]:
            for arguments in [[b"--backup="], [b"-b"], [b"--backup=simple"]]:
                compare(profile, arguments, {**environment, "VERSION_CONTROL": version}, True)
        compare(profile, [b"--backup="], environment, True)
        print(f"{profile}: {failed - before} failures")
    print(f"GNU cp option values: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
