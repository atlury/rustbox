#!/usr/bin/env python3
"""Compare locally built archive providers with the pinned Linux shared libraries."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

CASES = {
    "empty": "",
    "plain": "name=rustbox\ncount=3\nempty=\n",
    "groups": "[account]\nname=one\ncount=2\nempty=\n",
    "comments": "# comment\n[account]\nname=héllo\n",
    "duplicate": "name=first\nname=second\n",
}
LIBRARIES = {"econf": "libeconf.so.0", "xtables": "libxtables.so.12"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def symbols(path, dynamic=False):
    flags = ["-D"] if dynamic else []
    output = subprocess.check_output(["nm", "-g", "--defined-only", *flags, path], text=True)
    names = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[-2] in {"T", "D", "B", "R", "V", "W"}:
            names.add(fields[-1].split("@")[0])
    return names


def compare(directory):
    driver = Path(__file__).with_name("providers.c").resolve()
    libs, results = {}, {}
    for name, soname in LIBRARIES.items():
        shared = Path("/lib/x86_64-linux-gnu") / soname
        archive = directory / f"lib{name}.a"
        public = symbols(shared, dynamic=True)
        missing = public - symbols(archive)
        if not public or missing:
            raise ValueError(f"{name} has an empty or incomplete public symbol inventory: {sorted(missing)}")
        libs[name] = dict(shared_sha256=digest(shared), archive_sha256=digest(archive), public_symbols=len(public))
    profiles = ["gcc", "clang-18"]
    executions = 0
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, data in CASES.items():
            (root / name).write_text(data, encoding="utf-8")
        for cc in profiles:
            for mode in ("shared", "archive"):
                exe = root / f"{cc}-{mode}"
                args = ["-leconf", "-lxtables"] if mode == "shared" else [directory / f"lib{x}.a" for x in LIBRARIES] + ["-ldl", "-lm"]
                subprocess.run([cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations", driver, "-o", exe, *args], check=True)
                needed = subprocess.check_output(["readelf", "-d", exe], text=True)
                if any((f"[{lib}]" in needed) != (mode == "shared") for lib in LIBRARIES.values()):
                    raise ValueError(f"{cc} executable loaded a different provider than {mode}")
                for case in [*CASES, "nonexistent"]:
                    p = subprocess.run([exe, root / case], capture_output=True, cwd=root, env=dict(os.environ, LC_ALL="C"), check=True)
                    observed = hashlib.sha256(p.stdout + b"\0" + p.stderr).hexdigest()
                    if results.setdefault(case, observed) != observed:
                        raise ValueError(f"{cc} {mode} ABI differs for {case}")
                    executions += 1
    return dict(libraries=libs, compiler_profiles=profiles, case_digests=results,
                oracle_executions=executions, probe_sha256=digest(driver))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_directory", type=Path)
    print(json.dumps(compare(parser.parse_args().archive_directory.resolve()), indent=2, sort_keys=True))
