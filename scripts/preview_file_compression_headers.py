#!/usr/bin/env python3
"""Verify file's bounded compression header matcher in both public multicall invocation forms."""
# SPDX-License-Identifier: BSD-2-Clause
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys

from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import namespace_file_library
from preview_cargo_multicall import preview


def namespace(path, residues, release, stage):
    if residues:
        raise ValueError("unexpected file archive linkage inputs")
    archive, exports = namespace_file_library(path, stage)
    if exports != release["file_namespaced_symbols"]:
        raise ValueError("file C exports differ after the conversion")
    return archive, []


def compare_applet(binary, cc, report):
    base = Path("/rustbox-file")
    oracle = json.loads((ROOT / "evidence/file-5.48-oracle.json").read_bytes())
    canonical = base / ("canonical-" + cc) / "src/file"
    magic = base / "canonical-gcc/magic/magic"
    if (digest(magic.with_suffix(".mgc")) != oracle["compiled_magic_database"]["sha256"]
            or digest(canonical) != oracle["binaries"][cc]["sha256"]):
        raise ValueError(f"File {cc} canonical executable or magic database changed")
    subprocess.run([sys.executable, ROOT / "tests/file-oracle-differential.py", "--gcc", canonical,
                    "--clang", binary, "--magic", magic, "--upstream-tests", base / "normalized-source/tests",
                    "--output", report], check=True, stdout=subprocess.DEVNULL)
    row = json.loads(report.read_bytes())
    if not row["gcc_clang_exact"] or row["comparisons"] != oracle["cross_compiler_differential"]["comparisons"]:
        raise ValueError("incomplete File command comparison")
    return row["comparisons"]


def commands(elf, stage, *, compilers=("gcc", "clang")):
    results = {}
    for mode in ("applet", "subcommand"):
        folder = stage / mode
        folder.mkdir()
        binary = folder / "file"
        if mode == "applet":
            binary.symlink_to(elf)
        else:
            binary.write_text("#!/bin/sh\nexec " + shlex.quote(str(elf)) + ' file "$@"\n')
            binary.chmod(0o755)
        for cc in compilers:
            report = folder / (cc + ".json")
            results[mode + "-" + cc] = compare_applet(binary, cc, report)
    return dict(public_command_comparisons=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("parent", "log", "pilot", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    proof = json.loads((ROOT / "evidence/file-borrowed-compression-headers.json").read_bytes())
    preview(args.parent, args.log, args.pilot, args.output, proof["archive"], namespace, commands)
