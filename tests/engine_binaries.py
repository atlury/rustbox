#!/usr/bin/env python3
"""Linux integration check for a complete engine directory and a reference multicall."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_standalone import ROOT, engine_groups, static_elf


ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def invoke(path, name, args):
    p = subprocess.run([name, *args], executable=path, stdin=subprocess.DEVNULL,
                       capture_output=True, env=ENV, timeout=10)
    return p.returncode, p.stdout, p.stderr


def check(directory, reference):
    manifest = json.loads((ROOT / "specs/applet-security-manifest.json").read_text())
    groups = engine_groups(manifest["applets"], manifest["dispatch_aliases"])
    assert set(directory.iterdir()) == {directory / name for group in groups for name in group}
    seen = set()
    for group in groups:
        first = directory / group[0]
        static_elf(first)
        inode = first.stat().st_dev, first.stat().st_ino
        assert inode not in seen, group
        seen.add(inode)
        for name in group:
            binary = directory / name
            assert not binary.is_symlink() and binary.samefile(first), name
            expected = invoke(reference, name, ["--help"])
            got = invoke(binary, name, ["--help"])
            assert invoke(binary, "/usr/bin/" + name, ["--help"]) == invoke(reference, "/usr/bin/" + name, ["--help"]), name
            assert got == expected, (name, got[0], expected[0], got[2][:200])
        renamed = invoke(first, "rustbox", ["--help"])
        if len(group) == 1:
            assert renamed == invoke(reference, group[0], ["--help"]), group
        else:
            assert renamed[0] == 127 and not renamed[1], group
    for name, args in [("uname", ["-m"]), ("arch", []), ("sha256sum", []), ("[", ["0", "=", "0", "]"])]:
        assert invoke(directory / name, name, args) == invoke(reference, name, args), name
    print(f"{sum(map(len, groups))} public names, {len(seen)} independent inodes, all entry-point checks passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
