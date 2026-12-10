#!/usr/bin/env python3
"""Verify GNU's captured source metadata flow with finite syscall traces."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import re
import stat
import subprocess
import tempfile


def run(command, kind, options, injection=None):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-stat-") as work:
        root = Path(work)
        (root / "source").mkdir()
        (root / "referent").write_bytes(b"referent data\n")
        entry = root / "source/entry"
        if kind == "directory":
            entry.mkdir()
            (entry / "leaf").write_bytes(b"nested data\n")
        elif kind == "regular":
            entry.write_bytes(b"source data\n")
        else:
            entry.symlink_to("../referent" if kind == "link" else "absent")
        trace = root / "trace.log"
        extra = ['-e', 'inject='+injection] if injection else []
        result = subprocess.run(["strace", "-qq", "-e", "trace=stat,lstat,newfstatat,statx",
                                 "-o", str(trace), *extra, *command, *options, "source", "out"], cwd=root,
                                capture_output=True, timeout=10, env={**os.environ, "LC_ALL": "C"})
        if injection is None:
            assert result.returncode == 0 and not result.stdout and not result.stderr, result
        lines = trace.read_text().splitlines()
        if injection:
            assert any('(INJECTED)' in line for line in lines), (injection, lines)
        counts, targets = {}, []
        for line in lines:
            call = line.split('(', 1)[0]
            counts[call] = counts.get(call, 0) + 1
            name = re.search(r'"(source|out|source/entry|out/entry)"', line)
            if name:
                physical = call == 'lstat' or 'AT_SYMLINK_NOFOLLOW' in line
                targets.append((name[1], physical, call, counts[call]))
        calls = [line for line in lines if '"source/entry"' in line]
        # Normalize libc's stat/lstat and fstatat forms. Open-descriptor fstat
        # validation is independent of this pathname lookup and remains active.
        lookups = ["physical" if line.startswith("lstat(") or "AT_SYMLINK_NOFOLLOW" in line
                   else "logical" for line in calls]
        destination_calls = sum('"out/entry"' in line for line in lines)
        root_source_calls = sum('"source"' in line for line in lines)
        root_destination_calls = sum('"out"' in line for line in lines)
        tree = []
        for directory, dirs, files in os.walk(root / "out", followlinks=False):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                metadata = path.lstat()
                value = (os.readlink(path) if path.is_symlink() else
                         path.read_bytes() if path.is_file() else None)
                tree.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), value))
        return ((lookups, destination_calls, root_source_calls, root_destination_calls, sorted(tree),
                 result.returncode, result.stdout, result.stderr), targets)


def main():
    if not shutil.which("strace"):
        print("SKIP source metadata trace: strace unavailable")
        return 77
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    passed = failed = error_passed = 0
    for kind, options in [("regular", ["-R"]), ("directory", ["-R"]),
                          ("link", ["-RP"]), ("dangling", ["-RP"]),
                          ("link", ["-RL"]), ("link", ["-RH"])]:
        expected, expected_targets = run([oracle], kind, options)
        assert len(expected[0]) == 1, expected[0]
        assert expected[1] == (1 if kind == "directory" else 0), expected[1]
        assert expected[2] == 1, expected[2]
        actual, actual_targets = run([candidate, "cp"], kind, options)
        ok = expected == actual
        passed += ok
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {kind} {options}: GNU={expected[:4]} Rbox={actual[:4]}")
        if not ok:
            print("GNU tree:", expected[4])
            print("Rbox tree:", actual[4])
        # Compare semantic lookup positions before mapping their libc-specific
        # syscall names and indices. Every injected error is finite and applies
        # only to a pathname lookup in this isolated copy fixture.
        assert [target[:2] for target in expected_targets] == [target[:2] for target in actual_targets]
        for want_target, got_target in zip(expected_targets, actual_targets):
            for error in ['EIO', 'EACCES', 'ENOENT', 'EINTR', 'ENOSYS']:
                def inject(target):
                    return f'{target[2]}:error={error}:when={target[3]}'
                want, _ = run([oracle], kind, options, inject(want_target))
                got, _ = run([candidate, 'cp'], kind, options, inject(got_target))
                assert want == got, (kind, options, want_target, error, want, got)
                error_passed += 1
    print(f"GNU cp source metadata: {passed} pass, {failed} fail; {error_passed} pathname error comparisons pass")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
