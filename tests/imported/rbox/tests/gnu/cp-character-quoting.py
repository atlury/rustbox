#!/usr/bin/env python3
"""Compare cp filename quoting across locale transitions and byte sequences."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile


def run(command, name, action, overrides):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-character-") as work:
        root = os.fsencode(work)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("LC_") and key not in ("LOCPATH", "GCONV_PATH", "POSIXLY_CORRECT")}
        environment.update(LANG="C", LANGUAGE="C", TERM="dumb")
        environment.update(overrides)
        source, target = (name, b"out") if action in ("copy", "missing") else (b"source", name)
        if action != "missing":
            with open(root + b"/" + source, "wb") as output:
                output.write(b"new data")
        if action == "interactive":
            with open(root + b"/" + target, "wb") as output:
                output.write(b"old data")
        if action == "write-error":
            os.symlink(b"/dev/full", root + b"/" + target)
        options = [b"-i", b"--debug"] if action == "interactive" else [b"-v", b"--reflink=never"]
        invocation = [b"cp"] if len(command) == 1 else command
        result = subprocess.run(invocation + options + [b"--", source, target], executable=command[0],
                                cwd=root, capture_output=True, input=b"y\n", env=environment, timeout=10)
        if action == "write-error":
            contents = os.readlink(root + b"/" + target)
        elif os.path.exists(root + b"/" + target):
            with open(root + b"/" + target, "rb") as copied:
                contents = copied.read()
        else:
            contents = None
        return result.returncode, result.stdout, result.stderr, contents


def main():
    candidate = os.fsencode(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = os.fsencode(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    profiles = [(name, {"LC_ALL": name}) for name in ["C", "C.UTF-8", "en_US.UTF-8", "fr_FR.UTF-8",
                "sv_SE.ISO-8859-1", "rbox_missing", "rbox_missing.UTF-8"]]
    profiles += [("invalid-time", {"LANG": "C.UTF-8", "LC_TIME": "rbox_missing"}),
                 ("invalid-messages", {"LANG": "C.UTF-8", "LC_MESSAGES": "rbox_missing"}),
                 ("ctype-C-messages-French", {"LANG": "C", "LC_MESSAGES": "fr_FR.UTF-8"})]
    selected = os.environ.get("RBOX_CP_QUOTE_PROFILES")
    if selected:
        profiles = [(name, environment) for name, environment in profiles if name in selected.split(":" )]
    names = [b"plain", b"a'b", b"a'!b", b"a'\"b", b"a'\nb", b"a' b", b"a\\'b", b"a'~b", b"a':b",
             b"a'?b", b"a'{b", b"x\x01", b"x\x7f", b"x\xe9", b"x\xc3\xa9\xfftail", b"x\xff\xc3\xa9",
             b"x\xe2\x82", b"x\xc2\x85", b"x\x9b", b" \xe9'?"]
    names += [value.encode() for value in ["café", "x\u200b", "x\u2028", "x\ufeff", "x\ufdd0",
                                          "x😀", "x\U0001faea", "e\u0301", "é'字"]]
    names += [b"x\xf4\x90\x80\x80", b"x\xf8\x88\x80\x80\x80", b"x\xfd\xbf\xbf\xbf\xbf\xbf",
              b"x\xed\xa0\x80", b"x\xe0\x80", b"x\xe0\x80A"]
    total_passed = total_failed = 0
    for profile, environment in profiles:
        passed = failed = 0
        for name in names:
            for action in ["copy", "missing", "interactive", "write-error"]:
                expected = run([oracle], name, action, environment)
                actual = run([candidate, b"cp"], name, action, environment)
                ok = expected == actual
                passed += ok
                failed += not ok
                if not ok:
                    print(f"FAIL {profile} {name!r} {action}\nGNU: {expected!r}\nRbox: {actual!r}")
        total_passed += passed
        total_failed += failed
        print(f"{profile}: {passed} pass, {failed} fail")
    print(f"GNU cp character quoting: {total_passed} pass, {total_failed} fail")
    return bool(total_failed)


if __name__ == "__main__":
    raise SystemExit(main())
