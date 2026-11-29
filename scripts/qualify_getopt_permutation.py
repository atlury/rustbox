#!/usr/bin/env python3
"""Cold-build selected getopt replacements and compare their single multicall link against GNU."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import GETOPT_EXCHANGE, build
from gnulib_getopt_exchange import GENERATED
from qualify_projected_archives import checked_executable
from recount_identical_ffi import preserves_traversals
from test_getopt_permutation_commands import CASES
from test_gnulib_getopt_exchange import FIXTURE, PACKAGES, replacement, source_path
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/gnulib-getopt-exchange-oracles.json"
COMMANDS = ROOT / "evidence/gnulib-getopt-permutation-control.json"


def check_oracles():
    reports = read(ORACLE)
    if reports.keys() != PACKAGES.keys():
        raise ValueError("missing canonical GNU getopt oracle")
    profiles = {r + "/" + c for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    for package, oracle in reports.items():
        source = source_path(package)
        if (oracle["source_sha256"] != digest(source) or oracle["function_sha256"] != PACKAGES[package][2]
                or oracle["helper_sha256"] != sha256(replacement(package)).hexdigest()
                or oracle["header_sha256"] != digest(source.with_name("getopt_int.h"))
                or oracle["fixture_sha256"] != {n: digest(FIXTURE / n) for n in ("compare.c", "probe.rs")}
                or set(oracle["compilers"]) != profiles or any(v != dict(rotated=23936, idle=133280, memcheck=157216)
                                                              for v in oracle["compilers"].values())):
            raise ValueError(f"GNU getopt code or state coverage changed for {package}")
    return digest(ORACLE)


@census_scanners()
def cold(control, parent_folder, store):
    check_oracles()
    parent = read(parent_folder / "pilot.json")
    key = parent["archive"]
    if digest(parent_folder / Path(key).name) != parent["candidate_sha256"]:
        raise ValueError("invalid getopt compiler parent")
    package = Path(key).parts[2]
    order = [GETOPT_EXCHANGE]
    expected = build(control, key, parent, order)
    stage = expected["ffi_passes"][GETOPT_EXCHANGE]
    modules = stage["facts"]["modules"]
    if len(modules) != 1 or not preserves_traversals(parent, expected):
        raise ValueError("getopt compiler source occurrence or inherited traversal changed")
    record = next(iter(modules.values()))
    gain = 2 if package == "inetutils-2.8" else 1
    if (record["package"] != package or GENERATED[record["generated_sha256"]] != package
            or record["raw_pointer_types_removed"] != gain or stage["facts"]["raw_pointer_types_removed"] != gain):
        raise ValueError("unexpected getopt implementation in selected archive")
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + expected["candidate_sources_sha256"][:16])
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.is_dir():
            build(control, key, parent, order, folder)
        if read(folder / "pilot.json") != dict(expected, candidate_sha256=digest(folder / Path(key).name)):
            raise ValueError("cold getopt archive differs from pinned source replay")
    return folder


def group(control, empty, link_log, folders, output):
    oracle_sha = check_oracles()
    records = {}
    flags = []
    for folder in folders:
        row = read(folder / "pilot.json")
        key = row["archive"]
        if key in records or digest(folder / Path(key).name) != row["candidate_sha256"] or row["ffi_order"] != [GETOPT_EXCHANGE]:
            raise ValueError("unexpected or repeated getopt archive")
        records[key] = row["candidate_sha256"]
        flags.extend(["--identical" if row["control_sha256"] == row["candidate_sha256"] else "--replace", folder])
    if len(records) != 28 or {Path(k).parts[2] for k in records} != PACKAGES.keys() or read(empty)["archives"]:
        raise ValueError("getopt group requires all 28 cold archives and the original link")
    subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py", control, empty, link_log,
                    output, "--linux-archive-cache", *flags], check=True)
    elf = output / "linked/rustbox"
    inputs, commands = checked_executable(control, output / "selection.json", output / "verified.json", elf)
    if {k: item["pilot"]["candidate_sha256"] for k, item in inputs.items()} != records:
        raise ValueError("getopt grouped link differs from its 28 cold objects")
    results = output / "permutation.json"
    if not results.exists():
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results", "-w", "/work",
                        "-v", "rustbox-gawk-5.4.0:/rustbox-gawk:ro", "-v", "rustbox-inetutils-2.8:/rustbox-inetutils:ro",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "scripts/test_getopt_permutation_commands.py",
                        "/results/linked/rustbox", commands["binary_sha256"], "/results/permutation.json"], check=True)
    result, baseline = read(results), read(COMMANDS)
    if (result != dict(baseline, binary_sha256=digest(elf)) or result["comparisons"] != 8 * sum(map(len, CASES.values()))
            or result["driver_sha256"] != digest(ROOT / "scripts/test_getopt_permutation_commands.py")):
        raise ValueError("public GNU permutation results differ from the command control")
    return dict(binary_sha256=digest(elf), oracle_sha256=oracle_sha, archives=records, commands=commands,
                permutation=result, linked_sha256=digest(output / "verified.json"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    one = modes.add_parser("cold")
    for name in ("control", "parent_folder", "store"):
        one.add_argument(name, type=Path)
    all_tools = modes.add_parser("group")
    for name in ("control", "empty", "link_log", "output"):
        all_tools.add_argument(name, type=Path)
    all_tools.add_argument("folders", nargs="+", type=Path)
    args = cli.parse_args()
    if args.mode == "cold":
        print(cold(args.control, args.parent_folder, args.store))
    else:
        write_result(args.output / "getopt.json", group(args.control, args.empty, args.link_log, args.folders, args.output))
