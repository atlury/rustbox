#!/usr/bin/env python3
"""Exercise GNU directory metadata ordering with the parent metadata fixtures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path
import shutil
import tempfile


def main():
    spec = importlib.util.spec_from_file_location("cp_parents", Path(__file__).with_name("cp-parents.py"))
    fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixtures)
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-directory-metadata-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        profiles = [False, True] if os.geteuid() == 0 else [False]
        for ordinary in profiles:
            for layout in ["link", "partial", "file"]:
                for options in [[], ["-p"], ["--preserve=all"], ["--preserve=ownership"],
                                ["--preserve=mode"], ["--preserve=timestamps"]]:
                    expected = fixtures.run([oracle], options, layout, ordinary, recursive=True)
                    actual = fixtures.run([candidate, "cp"], options, layout, ordinary, recursive=True)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} {layout} {options}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
    print(f"GNU cp directory metadata: {passed} pass, {failed} fail")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
