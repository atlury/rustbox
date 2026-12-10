#!/usr/bin/env python3
"""Compare GNU text encoding aliases and custom configuration search paths."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def repeated_prompts(root, candidate, oracle, configuration):
    if shutil.which("strace") is None:
        print("SKIP cp encoding repeated prompts: strace unavailable")
        return True
    work = root / "repeated"
    work.mkdir()
    (work / "out").mkdir()
    names = ["first", "second", "third"]
    for name in names:
        (work / name).write_bytes(b"new " + name.encode())
    environment = {**os.environ, "LC_ALL": "xx.RBOX-UTF8", "LANGUAGE": "C", "TERM": "dumb",
                   "LOCPATH": str(root / "locales"), "GCONV_PATH": str(configuration)}
    environment.pop("POSIXLY_CORRECT", None)

    def run(command, trace):
        for name in names:
            (work / "out" / name).write_bytes(b"old " + name.encode())
        options = ["-i", "--debug", *names, "out"]
        if trace:
            result = subprocess.run(["strace", "-qq", "-e", "trace=open,openat", "-o", str(work / "trace"),
                                     *command, *options], cwd=work, input=b"oui\nn\n1\n",
                                    capture_output=True, env=environment, timeout=15)
        else:
            result = subprocess.run(["cp", *options], executable=command[0], cwd=work,
                                    input=b"oui\nn\n1\n", capture_output=True, env=environment, timeout=15)
        return result.returncode, result.stdout, result.stderr, [(work / "out" / name).read_bytes() for name in names]

    expected = run([oracle], False)
    actual = run([candidate, "cp"], True)
    trace = (work / "trace").read_text()
    opens = trace.count('"' + str(configuration / "gconv-modules") + '"')
    ok = expected == actual and opens == 1 and "gconv-modules.cache" not in trace and "locale-archive" not in trace
    print(f"{'PASS' if ok else 'FAIL'} repeated encoding prompts: custom configuration opens={opens}")
    if not ok:
        print("GNU:", expected)
        print("Rbox:", actual)
    return ok


def cache_profiles(root, candidate, oracle, responses):
    if os.geteuid() != 0 or shutil.which("chroot") is None or shutil.which("ldd") is None:
        print("SKIP cp encoding cache profiles: chroot and root required")
        return 0, 0
    isolate = root / "isolate"
    isolate.mkdir()

    def copy(source, destination=None):
        target = isolate / str(destination or source).lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    copy(candidate, "/bin/rbox")
    copy(oracle, "/bin/cp")
    for binary in [candidate, oracle]:
        linked = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10)
        for dependency in re.findall(r"/[^\s()]+", linked.stdout):
            if Path(dependency).is_file():
                copy(dependency)
    shutil.copytree(root / "locales/latin", isolate / "usr/lib/locale/latin")
    cache = next(Path("/usr/lib").glob("*/gconv/gconv-modules.cache"), None)
    if cache is None:
        print("SKIP cp encoding cache profiles: GNU cache fixture unavailable")
        return 0, 0
    directory = isolate / str(cache.parent).lstrip("/")
    directory.mkdir(parents=True, exist_ok=True)
    (isolate / "work").mkdir()
    chroot = shutil.which("chroot")
    data = b"alias RBOX-LATIN// ISO-8859-1//\n"
    main = directory / "gconv-modules"
    dropins = directory / "gconv-modules.d"
    dropins.mkdir()

    def run(binary, response, custom_path):
        (isolate / "work/source").write_bytes(b"new")
        (isolate / "work/target").write_bytes(b"old")
        environment = {"PATH": "/bin", "LANG": "C", "LANGUAGE": "C", "TERM": "dumb",
                       "LC_MESSAGES": "latin.RBOX-LATIN"}
        if custom_path:
            environment["GCONV_PATH"] = ""
        result = subprocess.run([chroot, str(isolate), *binary, "-i", "--debug",
                                 "/work/source", "/work/target"], input=response,
                                capture_output=True, env=environment, timeout=10)
        return result.returncode, result.stdout, result.stderr, (isolate / "work/target").read_bytes()

    passed = failed = 0
    for profile in ["missing-cache-main", "missing-cache-dropin", "cache-precedence", "empty-path-bypasses-cache"]:
        main.write_bytes(data if profile == "missing-cache-main" else b"")
        (dropins / "fixture.conf").write_bytes(b"" if profile == "missing-cache-main" else data)
        if profile == "cache-precedence":
            copy(cache)
        for response in responses:
            expected = run(["cp"], response, profile == "empty-path-bypasses-cache")
            actual = run(["rbox", "cp"], response, profile == "empty-path-bypasses-cache")
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} {profile} {response!r}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
    print(f"GNU cp encoding cache profiles: {passed} pass, {failed} fail")
    return passed, failed


def main():
    if shutil.which("localedef") is None:
        print("SKIP cp locale encoding: localedef unavailable")
        return 77
    spec = importlib.util.spec_from_file_location("cp_locale", Path(__file__).with_name("cp-locale.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    with tempfile.TemporaryDirectory(prefix="rbox-cp-encoding-") as work:
        root = Path(work)
        locales = root / "locales"
        locales.mkdir()
        for name, encoding in [("xx", "UTF-8"), ("latin", "ISO-8859-1")]:
            result = subprocess.run(["localedef", "--no-archive", "-i", "fr_FR", "-f", encoding,
                                     str(locales / name)], capture_output=True, timeout=30)
            if result.returncode:
                print("SKIP cp locale encoding: localedef fixture unavailable")
                return 77
        cases = []
        affirmative = b"alias RBOX-UTF8// ISO-10646/UTF8/\n"
        different = b"alias RBOX-UTF8// ISO-8859-1//\n"

        def add(label, configuration, name="xx.RBOX-UTF8", extra=None):
            directory = root / label
            directory.mkdir()
            (directory / "gconv-modules").write_bytes(configuration)
            overrides = {"LC_ALL": None, "LANG": "C", "LC_MESSAGES": name,
                         "LOCPATH": str(locales), "GCONV_PATH": str(directory)}
            overrides.update(extra or {})
            cases.append((label, overrides))
            return directory

        add("alias", affirmative)
        add("mixed-case", b"alias rBoX-UtF8// iso-10646/utf8/\n")
        add("vertical-tab", b"\x0balias\x0bRBOX-UTF8//\x0bISO-10646/UTF8/\n")
        add("form-feed", b"\x0calias\x0cRBOX-UTF8//\x0cISO-10646/UTF8/\n")
        add("comments", b"# comment\n\n\t" + affirmative.rstrip() + b" # suffix\n")
        add("long-whitespace", b" " * 600 + affirmative)
        add("no-final-newline", affirmative.rstrip())
        add("duplicate-first", affirmative + different)
        add("duplicate-reversed", different + affirmative)
        add("uppercase-keyword", affirmative.replace(b"alias", b"ALIAS"))
        add("alias-chain", b"alias RBOX-UTF8// UTF-8//\n")
        add("incomplete-alias", b"alias RBOX-UTF8//\n")
        add("nul-line", b"alias RBOX-UTF8//\0 ISO-10646/UTF8/\n")
        add("module-first", b"module RBOX-UTF8// INTERNAL absent-fixture 1\n" + affirmative)
        add("alias-first", affirmative + b"module RBOX-UTF8// INTERNAL absent-fixture 1\n")
        add("module-incomplete", b"module RBOX-UTF8// INTERNAL\n" + affirmative)
        add("builtin-alias-replaced", b"alias UTF8// OTHER//\n", "xx.UTF8")
        add("builtin-alias-conflict", b"module UTF8// INTERNAL absent-fixture 1\n", "xx.UTF8")
        add("builtin-module-name", b"alias ISO-10646/UTF8/ OTHER//\n" + affirmative)
        add("full-category-selection", affirmative, extra={"LC_ALL": "xx.RBOX-UTF8"})
        add("missing-other-category", affirmative, extra={"LC_TIME": "missing"})
        first = add("first-directory", affirmative)
        second = add("second-directory", different)
        for label, path in [("path-order", f"{first}:{second}"), ("path-reversed", f"{second}:{first}"),
                            ("empty-components", f":{first}::"), ("missing-first", f"{root}/absent:{first}"),
                            ("relative-directory", f"../{root.name}/first-directory")]:
            add(label, b"", extra={"GCONV_PATH": path})
        for label, files in [
            ("dropin", [("a.conf", affirmative)]),
            ("dropin-order", [("z.conf", affirmative), ("a.conf", different)]),
            ("dropin-keyword", [("a.conf", b"ALIAS RBOX-UTF8// ISO-10646/UTF8/\n")]),
            ("dropin-suffix", [("a.CONF", affirmative), (".conf", affirmative)]),
            ("main-before-dropin", [("a.conf", different)]),
        ]:
            directory = add(label, affirmative if label == "main-before-dropin" else b"")
            dropins = directory / "gconv-modules.d"
            dropins.mkdir()
            for name, data in files:
                (dropins / name).write_bytes(data)
        directory = add("dropin-symlink", b"")
        (directory / "source").write_bytes(affirmative)
        (directory / "gconv-modules.d").mkdir()
        (directory / "gconv-modules.d/a.conf").symlink_to("../source")
        for path in ["", ":", str(root / "absent")]:
            for name in ["xx.UTF8", "latin.LATIN1", "latin.ISO8859-1", "latin.CP819", "latin.CSISOLATIN1"]:
                add(f"defaults-{len(cases)}", b"", name, {"GCONV_PATH": path})
        responses = [b"y\n", b"n\n", b"1\n", b"oui\n", b"ja\n"]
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
        print(f"GNU cp locale encoding: {passed} pass, {failed} fail")
        _, cache_failed = cache_profiles(root, candidate, oracle, responses)
        failed += cache_failed
        failed += not repeated_prompts(root, candidate, oracle, first)
        return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
