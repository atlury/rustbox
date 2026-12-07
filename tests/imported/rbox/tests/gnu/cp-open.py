#!/usr/bin/env python3
"""Compare regular destination creation, replacement, and error ordering."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


def run(command, options, layout, ordinary=False, posix=False):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-open-") as work:
        root = Path(work)
        root.chmod(0o755)
        (root / "source").write_bytes(b"source data\n")
        (root / "out").mkdir()
        (root / "out").chmod(0o777)
        target = root / "out/target"
        if layout in ("existing", "unwritable", "readonly-parent", "unreadable"):
            target.write_bytes(b"previous data\n")
            if ordinary and layout != "unwritable":
                os.chown(target, 65534, 65534)
        elif layout in ("dangling", "loop", "link"):
            target.symlink_to("target" if layout == "loop" else "referent")
            if layout == "link":
                (root / "out/referent").write_bytes(b"referent data\n")
                if ordinary:
                    os.chown(root / "out/referent", 65534, 65534)
        if layout.startswith("readonly"):
            (root / "out").chmod(0o555)
        if layout == "unreadable":
            (root / "source").chmod(0)
        destination = "out/target/" if layout == "trailing" else "out/target"
        kwargs = ({"user": 65534, "group": 65534, "extra_groups": []} if ordinary else {})
        env = {**os.environ, "LC_ALL": "C", "TZ": "UTC0"}
        env.pop("POSIXLY_CORRECT", None)
        if posix:
            env["POSIXLY_CORRECT"] = "1"
        invocation = ["cp"] if len(command) == 1 else command
        result = subprocess.run(invocation + options + ["source", destination], executable=command[0],
                                cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=10, env=env, **kwargs)
        (root / "source").chmod(0o644)
        snapshot = []
        for path in sorted((root / "out").iterdir()):
            metadata = path.lstat()
            content = (os.readlink(path) if path.is_symlink() else
                       path.read_bytes() if path.is_file() else None)
            snapshot.append((path.name, stat.S_IFMT(metadata.st_mode), stat.S_IMODE(metadata.st_mode),
                             metadata.st_uid, metadata.st_gid, content))
        (root / "out").chmod(0o755)
        return result.returncode, result.stdout, result.stderr, snapshot


def main():
    original = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-open-bin-") as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries) / "rbox")
        shutil.copyfile(original, candidate)
        os.chmod(candidate, 0o755)
        cases = []
        profiles = [False, True] if os.geteuid() == 0 else [False]
        for ordinary in profiles:
            for layout in ["new", "existing", "unwritable", "readonly-parent", "readonly-new",
                           "dangling", "loop", "trailing", "unreadable", "link"]:
                for options in [["--debug"], ["-fv"], ["-f", "--debug"], ["-bv"], ["-fbv"],
                                ["-v", "--remove-destination"], ["-v", "--attributes-only"],
                                ["-fv", "--attributes-only"], ["--debug", "--reflink=always"],
                                ["-f", "--debug", "--reflink=always"]]:
                    cases.append((options, layout, ordinary, False))
            for options in [["--debug"], ["-f", "--debug"], ["-fv", "--attributes-only"]]:
                cases.append((options, "dangling", ordinary, True))
        for options, layout, ordinary, posix in cases:
            expected = run([oracle], options, layout, ordinary, posix)
            actual = run([candidate, "cp"], options, layout, ordinary, posix)
            ok = expected == actual
            passed += ok
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'} ordinary={ordinary} posix={posix} {layout} {options}")
            if not ok:
                print("GNU:", expected)
                print("Rbox:", actual)
        if shutil.which("strace"):
            for layout, options in [("new", []), ("existing", []), ("existing", ["--attributes-only"])]:
                expected = trace_open([oracle], layout, options)
                actual = trace_open([candidate, "cp"], layout, options)
                ok = expected == actual
                passed += ok
                failed += not ok
                print(f"{'PASS' if ok else 'FAIL'} syscall flags/close order {layout} {options}")
                if not ok:
                    print("GNU:", expected)
                    print("Rbox:", actual)
        else:
            print("SKIP syscall comparisons: strace unavailable")
    print(f"GNU cp open: {passed} pass, {failed} fail")
    return bool(failed)


def trace_open(command, layout, options):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-open-trace-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"trace source\n")
        if layout == "existing":
            (root / "target").write_bytes(b"trace target\n")
        trace = root / "trace.log"
        result = subprocess.run(["strace", "-qq", "-e", "trace=open,openat,close", "-o", str(trace),
                                 *command, *options, "source", "target"], cwd=root,
                                capture_output=True, timeout=10, env={**os.environ, "LC_ALL": "C"})
        assert result.returncode == 0, result.stderr
        active, events = {}, []
        for line in trace.read_text().splitlines():
            opened = re.match(r'(?:open|openat)\([^\"]*"(source|target)", ([^)]*)\)\s+= (\d+)', line)
            if opened:
                name, flags, descriptor = opened.groups()
                flags = set(flags.split(",", 1)[0].split("|")) - {"O_LARGEFILE"}
                active[int(descriptor)] = name
                events.append(("open", name, sorted(flags)))
            closed = re.match(r'close\((\d+)\)\s+= 0', line)
            if closed and int(closed[1]) in active:
                events.append(("close", active.pop(int(closed[1]))))
        assert len(events) == 4 and not active, events
        assert events[-2:] == [("close", "target"), ("close", "source")], events
        flags = events[1][2]
        assert ("O_EXCL" in flags) == (layout == "new"), events
        assert ("O_CREAT" in flags) == (layout == "new"), events
        assert ("O_TRUNC" in flags) == (layout == "existing" and not options), events
        return events


if __name__ == "__main__":
    raise SystemExit(main())
