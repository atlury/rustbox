#!/usr/bin/env python3
"""Check standard wide streams in two locales and the C locale in an empty Linux root."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copy2, which
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().with_name("stdio.c")
CASES = {"C": b"text\n", "C.UTF-8": "á日\n".encode()}


def check(executable, locale, *, root=None):
    command = [executable] if root is None else [which("chroot") or "/usr/sbin/chroot", root, "/stream"]
    payload = CASES[locale]
    result = subprocess.run(command, input=payload, capture_output=True, env=dict(os.environ, LC_ALL=locale))
    return dict(status=result.returncode, stdout_matches=result.stdout == payload, stderr=result.stderr.hex())


def compare(compiler, link_flags, binary=None):
    results = {}
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for mode in ("shared", "static"):
            executable = stage / mode
            if mode == "static" and binary is not None:
                copy2(binary, executable)
            else:
                flags = ["-static", *link_flags] if mode == "static" else []
                subprocess.run([compiler, "-O2", *flags, SOURCE, "-o", executable], check=True)
            notes = subprocess.check_output(["readelf", "-l", "-d", executable], text=True)
            if mode == "static" and ("INTERP" in notes or "(NEEDED)" in notes):
                raise ValueError("static test has a runtime loader or shared dependency")
            cases = {lc: check(executable, lc) for lc in CASES}
            if mode == "static":
                root = stage / "root"
                root.mkdir()
                copy2(executable, root / "stream")
                cases["empty-root/C"] = check(executable, "C", root=root)
            results[mode] = dict(elf_sha256=sha256(executable.read_bytes()).hexdigest(), cases=cases)
    return dict(compiler=compiler, source_sha256=sha256(SOURCE.read_bytes()).hexdigest(), profiles=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--cc", default="gcc")
    cli.add_argument("--static-elf", type=Path, help="check an already linked static stream fixture")
    cli.add_argument("--link-arg", action="append", default=[])
    args = cli.parse_args()
    if args.static_elf and args.link_arg:
        cli.error("an already linked ELF cannot take linker arguments")
    report = compare(args.cc, args.link_arg, args.static_elf)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    raise SystemExit(any(r != dict(status=0, stdout_matches=True, stderr="")
                         for mode in report["profiles"].values() for r in mode["cases"].values()))
