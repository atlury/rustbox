#!/usr/bin/env python3
"""Compare GNU locale search paths, fallback ordering, and encoding checks."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    if shutil.which("localedef") is None:
        print("SKIP cp locale paths: localedef unavailable")
        return 77
    spec = importlib.util.spec_from_file_location("cp_locale", Path(__file__).with_name("cp-locale.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    with tempfile.TemporaryDirectory(prefix="rbox-cp-locale-path-") as work:
        root = Path(work)
        compiled = root / "compiled"
        compiled.mkdir()
        for name, encoding in [("fr_FR", "UTF-8"), ("sv_SE", "UTF-8"), ("fr_FR", "ISO-8859-1")]:
            result = subprocess.run(["localedef", "--no-archive", "-i", name, "-f", encoding,
                                     str(compiled / (name + "." + encoding))], capture_output=True, timeout=30)
            if result.returncode:
                print("SKIP locale path: localedef fixture unavailable", result.stderr.decode(errors="replace"))
                return 77

        def install(directory, name, data="fr_FR.UTF-8"):
            directory.mkdir(parents=True, exist_ok=True)
            shutil.copytree(compiled / data, directory / name)

        cases = []

        def add(label, path, name, **overrides):
            environment = {"LC_ALL": None, "LANG": "C", "LC_MESSAGES": name, "LOCPATH": str(path)}
            environment.update(overrides)
            cases.append((label, environment))

        add("exact", compiled, "fr_FR.UTF-8")
        add("absolute-locale-name", "/", str(compiled / "fr_FR.UTF-8"))
        add("all-categories", compiled, "fr_FR.UTF-8", LC_ALL="fr_FR.UTF-8")
        add("mixed-categories", compiled, "fr_FR.UTF-8", LC_CTYPE="sv_SE.UTF-8")
        add("missing-category", compiled, "fr_FR.UTF-8", LC_TIME="missing")
        add("empty-path-archive", "", "fr_FR.UTF-8")
        add("colon-path-no-archive", ":", "fr_FR.UTF-8")
        add("missing-path-no-archive", root / "missing", "fr_FR.UTF-8")
        add("empty-path-components", f":{compiled}::", "fr_FR.UTF-8")
        add("default-path-appended", compiled, "C.UTF-8")
        for spelling in ["UTF-8", "UTF8", "utf8", "ISO-IR-193", "OSF05010001", "uTf_8", "ISO-8859-1"]:
            path = root / ("codeset-" + spelling)
            install(path, "xx")
            add("codeset-" + spelling, path, "xx." + spelling)
        order = ["xx_YY.UTF-8@formal", "xx_YY.utf8@formal", "xx_YY@formal", "xx.UTF-8@formal",
                 "xx.utf8@formal", "xx@formal", "xx_YY.UTF-8", "xx_YY.utf8", "xx_YY",
                 "xx.UTF-8", "xx.utf8", "xx"]
        for index, name in enumerate(order):
            path = root / ("fallback-" + str(index))
            install(path, name)
            add("fallback-" + name, path, "xx_YY.UTF-8@formal")
            if index + 1 < len(order):
                earlier = root / ("precedence-" + str(index))
                install(earlier, order[index + 1], "sv_SE.UTF-8")
                add("precedence-" + name, f"{earlier}:{path}", "xx_YY.UTF-8@formal")
        first, second = root / "first", root / "second"
        install(first, "xx.UTF-8")
        install(second, "xx.UTF-8", "sv_SE.UTF-8")
        add("directory-order", f"{first}:{second}", "xx.UTF-8")
        add("reverse-directory-order", f"{second}:{first}", "xx.UTF-8")
        install(first, "xx.ISO-8859-1")
        install(second, "xx.ISO-8859-1", "fr_FR.ISO-8859-1")
        add("first-encoding-mismatch", f"{first}:{second}", "xx.ISO-8859-1")
        add("first-encoding-match", f"{second}:{first}", "xx.ISO-8859-1")
        responses = [b"y\n", b"n\n", b"1\n", b"oui\n", b"ja\n", "はい\n".encode()]
        passed = failed = 0
        for label, overrides in cases:
            for response in responses:
                expected = helper.run([oracle], "C", response, True, False, overrides)
                actual = helper.run([candidate, "cp"], "C", response, True, False, overrides)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} {label} {response!r}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
        print(f"GNU cp locale paths: {passed} pass, {failed} fail")
        return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
