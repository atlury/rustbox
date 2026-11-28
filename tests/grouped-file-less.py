#!/usr/bin/env python3
"""Link a cold File or Less archive with its package bridge and compare both canonical compilers."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cargo_private_inlines import ROOT, digest
from qualify_iproute2_combined_names import write_result
from preview_file_compression_headers import compare_applet as check_file
from preview_less_message_catalog import compare_applet as check_less


def check(directory, output):
    pilot = directory / "pilot.json"
    row = json.loads(pilot.read_bytes())
    source = Path(row["archive"])
    package = source.parts[2]
    libraries = {"file-5.48": ["bz2", "lz", "lzma", "seccomp", "z", "zstd"], "less-710": ["tinfo"]}
    if package not in libraries:
        raise ValueError(f"unsupported archive {source}")
    archive = directory / source.name
    if digest(archive) != row["candidate_sha256"] or digest(ROOT / source) != row["control_sha256"]:
        raise ValueError("package archive differs from its compiler receipt")
    name = package.split("-")[0]
    driver = ROOT / "tests" / (name + "-oracle-differential.py")
    bridge = ROOT / "bridges" / (name + "_main.c")
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        exe = stage / name
        subprocess.run(["clang-18", "-O2", "-g", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                        "-o", exe, bridge, archive, *["-l" + lib for lib in libraries[package]],
                        "-ldl", "-lpthread", "-lm"], check=True)
        if name == "less":
            (stage / "lessecho").symlink_to(exe)
        suites = {}
        for cc in ("gcc", "clang"):
            report = stage / (cc + ".json")
            passed = check_file(exe, cc, report) if name == "file" else check_less(stage, cc, report)
            suites[cc] = dict(passed=passed, report_sha256=digest(report))
        write_result(output, dict(pilot_sha256=digest(pilot), candidate_archive_sha256=digest(archive),
                                  bridge_sha256=digest(bridge), driver_sha256=digest(driver),
                                  executable_sha256=digest(exe), suites=suites))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    check(args.directory, args.output)
