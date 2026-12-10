#!/usr/bin/env python3
"""Compare installed GNU locale data and category selection across libc builds."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path
import subprocess


def main():
    spec = importlib.util.spec_from_file_location("cp_locale", Path(__file__).with_name("cp-locale.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    locales = subprocess.check_output(["locale", "-a"], env={**os.environ, "LC_ALL": "C"}).decode().splitlines()
    responses = [b"y\n", b"n\n", b"1\n", b"+\n", b"oui\n", b"ja\n", "はい\n".encode()]
    cases = [(name, response, None) for name in locales for response in responses]
    for name in ["fr_FR.UTF8", "fr_FR.UTF-8", "fr_FR.uTf_8", "sv_SE.ISO-8859-1", "sv_SE.88591"]:
        cases.extend((name, response, None) for response in responses)
    for overrides in [
        {"LC_ALL": None, "LANG": "C.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8"},
        {"LC_ALL": "C", "LANG": "fr_FR.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8"},
        {"LC_ALL": "", "LANG": "C.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8"},
        {"LC_ALL": None, "LANG": "fr_FR.UTF-8", "LC_MESSAGES": ""},
        {"LC_ALL": None, "LANG": "C.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8", "LC_CTYPE": "rbox_missing_locale"},
        {"LC_ALL": None, "LANG": "C.UTF-8", "LC_MESSAGES": "fr_FR.UTF-8", "LC_TIME": "rbox_missing_locale"},
    ]:
        cases.extend(("C", response, overrides) for response in responses)
    for ctype in ["C", "C.UTF-8", "sv_SE.ISO-8859-1"]:
        for messages in ["en_US.UTF-8", "fr_FR.UTF-8", "sv_SE.UTF-8", "ja_JP.UTF-8"]:
            overrides = {"LC_ALL": None, "LANG": "C", "LC_CTYPE": ctype, "LC_MESSAGES": messages}
            cases.extend(("C", response, overrides) for response in
                         [b"1\n", b"oui\n", b"ja\n", "はい\n".encode(), "Ｙ\n".encode()])
    passed = failed = 0
    for name, response, overrides in cases:
        expected = helper.run([oracle], name, response, True, False, overrides)
        actual = helper.run([candidate, "cp"], name, response, True, False, overrides)
        ok = expected == actual
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {name} {response!r} {overrides}")
        if not ok:
            print("GNU:", expected)
            print("Rbox:", actual)
    print(f"GNU cp locale archive: {passed} pass, {failed} fail ({len(locales)} installed locale names)")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
