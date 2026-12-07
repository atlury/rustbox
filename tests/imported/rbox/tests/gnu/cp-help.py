#!/usr/bin/env python3
"""Compare GNU help markup and output failures across terminal settings."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path


def main():
    helper_path = Path(__file__).with_name("cp-output.py")
    spec = importlib.util.spec_from_file_location("cp_output", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    for term in [None, "", "dumb", "xterm", "xterm-256color", "linux", "vt100", "DUMB"]:
        for layout in ["help", "version"]:
            for output in ["capture", "terminal", "closed", "full", "readonly", "pipe-ignored", "pipe-default"]:
                expected = helper.run([oracle], layout, output, term=term)
                actual = helper.run([candidate, "cp"], layout, output, term=term)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} TERM={term!r} {layout} {output}")
                if not ok:
                    print("GNU:", expected[:3])
                    print("Rbox:", actual[:3])
    print(f"GNU cp help: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
