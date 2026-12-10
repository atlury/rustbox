#!/usr/bin/env python3
"""Check default GNU locale aliases in a disposable filesystem namespace."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    if any(shutil.which(command) is None for command in ["chroot", "ldd", "localedef"]):
        print("SKIP cp locale aliases: chroot, ldd and localedef are required")
        return 77
    if os.geteuid() != 0:
        print("SKIP cp locale aliases: chroot requires root")
        return 77
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    chroot = shutil.which("chroot")
    with tempfile.TemporaryDirectory(prefix="rbox-cp-locale-alias-") as work:
        root = Path(work)

        def copy(source, destination=None):
            target = root / str(destination or source).lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

        copy(candidate, "/bin/rbox")
        copy(oracle, "/bin/cp")
        for binary in [candidate, oracle]:
            linked = subprocess.run(["ldd", str(binary)], capture_output=True, text=True, timeout=10)
            for dependency in re.findall(r"/[^\s()]+", linked.stdout):
                if Path(dependency).is_file():
                    copy(dependency)
        copy("/usr/lib/locale/locale-archive")
        for source in Path("/usr/lib").glob("*/gconv/gconv-modules.cache"):
            copy(source)
        locale_root = root / "usr/lib/locale"
        for language in ["fr_FR", "sv_SE"]:
            result = subprocess.run(["localedef", "--no-archive", "-i", language, "-f", "UTF-8",
                                     str(locale_root / (language + ".UTF-8"))],
                                    capture_output=True, timeout=30)
            if result.returncode:
                print("SKIP cp locale aliases: localedef fixture unavailable")
                return 77
        alias = root / "usr/share/locale/locale.alias"
        alias.parent.mkdir(parents=True)
        alias.write_bytes(b"# Fixture aliases\n\n  rbox_french\tfr_FR.UTF-8  # comment\n"
                          b"\x0brbox_swedish\x0bsv_SE.UTF-8\nrbox_chain rbox_french\n"
                          b"fr_FR.utf8 sv_SE.UTF-8\nrbox_missing missing\n"
                          b"rbox_incomplete\nrbox_posix POSIX\n")
        (root / "work").mkdir()
        responses = [b"y\n", b"n\n", b"1\n", b"oui\n", b"ja\n"]

        def run(binary, name, response, locpath):
            (root / "work/source").write_bytes(b"new")
            (root / "work/target").write_bytes(b"old")
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith("LC_") and key not in ("LOCPATH", "POSIXLY_CORRECT", "GCONV_PATH")}
            environment.update(LANG="C", LANGUAGE="C", LC_MESSAGES=name, TERM="dumb", PATH="/bin")
            if locpath is not None:
                environment["LOCPATH"] = locpath
            result = subprocess.run([chroot, str(root), *binary, "-i", "--debug",
                                     "/work/source", "/work/target"], input=response,
                                    capture_output=True, env=environment, timeout=10)
            return result.returncode, result.stdout, result.stderr, (root / "work/target").read_bytes()

        passed = failed = 0
        for locpath in [None, "/usr/lib/locale"]:
            for name in ["rbox_french", "RBOX_FRENCH", "rbox_swedish", "rbox_chain", "fr_FR.utf8",
                         "rbox_missing", "rbox_incomplete", "rbox_posix"]:
                for response in responses:
                    expected = run(["cp"], name, response, locpath)
                    actual = run(["rbox", "cp"], name, response, locpath)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    print(f"{'PASS' if ok else 'FAIL'} {name} {response!r} LOCPATH={locpath}")
                    if not ok:
                        print("GNU:", expected)
                        print("Rbox:", actual)
        print(f"GNU cp locale aliases: {passed} pass, {failed} fail")
        return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
