#!/usr/bin/env python3
"""Compile the bounded OS lookup on one selected archive and compare its public C ABI with both canonical compilers."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
import json
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import BOUNDED_CMSG, E2FS_OS_NAMES, LEAF_LAYOUTS, build
from e2fsprogs_os_names import CANONICAL, HELPER
from qualify_ffi_cohort import remaining_passes
from test_e2fsprogs_os_names import TEST
from verify_unused_type_rebase import ROOT, digest, read, write_result


def verify_lookup(control, archive_sha256, report):
    from test_e2fsprogs_bitmap_bits import companion_objects
    expected = {p.name: digest(p) for p in companion_objects(read(control))}
    if (report["archive_sha256"] != archive_sha256 or report["control_sha256"] != digest(control)
            or report["canonical_sha256"] != CANONICAL or report["companion_objects"] != expected
            or report["helper_sha256"] != digest(HELPER) or report["driver_sha256"] != digest(TEST / "compare.c")
            or set(report["compilers"]) != {"gcc", "clang-18"} or report["comparisons"] != 35024
            or any(v != dict(cases={"C": 8756, "C.UTF-8": 8756}, memcheck_cases=8756)
                   for v in report["compilers"].values())):
        raise ValueError("canonical lookup or allocator checks do not match the candidate archive")


def qualify(control, prior, output, *, cmsg=False):
    parent = read(prior / "pilot.json")
    key = parent["archive"]
    name = Path(key).name
    if (Path(key).parts[2] != "e2fsprogs-1.47.4" or parent["candidate_sha256"] != digest(prior / name)
            or parent["control_sha256"] != read(control)["source_library_sha256"][key]):
        raise ValueError("unrecognized E2fsprogs compiler parent")
    wanted = [LEAF_LAYOUTS, E2FS_OS_NAMES]
    if cmsg:
        wanted.append(BOUNDED_CMSG)
    order = remaining_passes(parent, wanted)
    if E2FS_OS_NAMES not in order:
        raise ValueError("parent already contains the bounded OS-name table")
    output.mkdir(parents=True, exist_ok=True)
    folder = output / Path(name).stem
    row = build(control, key, parent, order)
    if not folder.exists():
        build(control, key, parent, order, folder)
    archive = folder / name
    cold = read(folder / "pilot.json")
    if dict(row, candidate_sha256=digest(archive)) != cold:
        raise ValueError("independent source replay differs from the cold-built engine")
    report_path = output / (Path(name).stem + "-abi.json")
    if report_path.exists():
        report = read(report_path)
    else:
        report = json.loads(subprocess.check_output([sys.executable, "-B", ROOT / "scripts/test_e2fsprogs_os_names.py",
                                                     "--archive", archive, "--control", control]))
    verify_lookup(control, cold["candidate_sha256"], report)
    write_result(report_path, report)
    result = dict(archive=key, directory=str(folder.resolve().relative_to(ROOT)), pilot_sha256=digest(folder / "pilot.json"),
                archive_sha256=digest(archive), canonical_comparisons=report["comparisons"], abi_sha256=digest(report_path),
                additional_pointer_types=cold["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"])
    if BOUNDED_CMSG in order:
        from bounded_cmsg_next import checked_oracle
        result["cmsg"] = checked_oracle(cold["ffi_passes"][BOUNDED_CMSG]["facts"])
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("control", "prior_archive_directory", "output"):
        p.add_argument(field, type=Path)
    p.add_argument("--bounded-cmsg", action="store_true")
    args = p.parse_args()
    print(json.dumps(qualify(args.control, args.prior_archive_directory, args.output, cmsg=args.bounded_cmsg), sort_keys=True, indent=2))
