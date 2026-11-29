#!/usr/bin/env python3
"""Cold-build bounded GNU path helpers and verify the chosen group in the Linux multicall."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import BASENAME, build
from gnulib_basename import checked_oracle
from qualify_projected_archives import checked_executable
from recount_identical_ffi import preserves_traversals, traversal_facts
from test_compiled_gnulib_basename import verify_group
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/gnulib-basename-oracles.json"
RANK = ROOT / "evidence/gnulib-basename-source.json"


@census_scanners()
def qualify(control, previous, empty, link_log, store, output, keys):
    oracle = checked_oracle(ORACLE)
    manifest, ranking = read(previous), read(RANK)
    if (manifest["parent_link_sha256"] != digest(control) or ranking["control_sha256"] != digest(control)
            or read(empty)["archives"] or not keys or len(set(keys)) != len(keys) or set(keys) - ranking["archives"].keys()):
        raise ValueError("invalid GNU path group or compiler selection")
    store.mkdir(exist_ok=True, parents=True)
    hashes, flags = {}, []
    for key in sorted(keys):
        parent = manifest["archives"][key]
        row, folder = parent["pilot"], ROOT / parent["directory"]
        if read(folder / "pilot.json") != row or digest(folder / Path(key).name) != row["candidate_sha256"]:
            raise ValueError("selected path compiler parent changed")
        known = ranking["archives"][key]["facts"]
        if BASENAME not in traversal_facts(row):
            expected = build(control, key, row, [BASENAME])
            if not preserves_traversals(row, expected) or traversal_facts(expected).get(BASENAME) != known:
                raise ValueError(f"bounded GNU path facts or previous traversals changed in {key}")
            folder = store / (Path(key).stem + "-" + expected["candidate_sources_sha256"][:16])
            with folder.with_suffix(".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if not folder.exists():
                    build(control, key, row, [BASENAME], folder)
                row = read(folder / "pilot.json")
                if row != dict(expected, candidate_sha256=digest(folder / Path(key).name)):
                    raise ValueError("cold archive does not implement the projected GNU path sources")
        if traversal_facts(row).get(BASENAME) != known:
            raise ValueError(f"unrecognized inherited path traversal in {key}")
        hashes[key] = row["candidate_sha256"]
        flags.extend(["--identical" if hashes[key] == row["control_sha256"] else "--replace", folder])
    subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py", control, empty, link_log,
                    output, "--linux-archive-cache", *flags], check=True)
    actual, commands = checked_executable(control, output / "selection.json", output / "verified.json", output / "linked/rustbox")
    if {k: item["pilot"]["candidate_sha256"] for k, item in actual.items()} != hashes:
        raise ValueError("GNU path archive inputs changed during link")
    compiled = verify_group(output, keys)
    return dict(compiled=compiled, binary_sha256=commands["binary_sha256"], archives=hashes, commands=commands, oracle_sha256=oracle,
                verified_sha256=digest(output / "verified.json"), compiler_selection_sha256=digest(previous))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "empty", "link_log", "store", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("keys", nargs="+")
    args = cli.parse_args()
    write_result(args.output / "basename.json", qualify(args.control, args.previous, args.empty, args.link_log,
                                                       args.store, args.output, args.keys))
