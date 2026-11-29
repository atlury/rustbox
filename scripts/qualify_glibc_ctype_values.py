#!/usr/bin/env python3
"""Cold-build validated glibc table substitutions on the exact selected compiler parent."""
# SPDX-License-Identifier: 0BSD
import argparse
import fcntl
from pathlib import Path

from build_ffi_cohort import BASENAME, CTYPE_VALUES, build
from recount_identical_ffi import preserves_traversals, traversal_facts
from test_portable_ctype_values import checked
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read

RANK = ROOT / "evidence/glibc-ctype-table-source.json"
GNU = ROOT / "evidence/glibc-ctype-table-gnu-combined.json"


def reviewed(key, control, *, gnu=False):
    rank = read(RANK)
    if rank["control_sha256"] != digest(control):
        raise ValueError("glibc source ranking belongs to another control")
    facts = rank["archives"][key]["facts"]
    if gnu:
        plan = read(GNU)
        if (plan["control_sha256"] != rank["control_sha256"] or plan["selection_sha256"] != rank["selection_sha256"]
                or plan["inputs"][key]["facts"] != facts):
            raise ValueError("GNU parser and independent glibc expression inventories disagree")
    return facts


def checked_stage(row):
    known = read(RANK)["archives"][row["archive"]]["facts"]
    stage = row["ffi_passes"][CTYPE_VALUES]
    if stage["facts"] != known or stage["before"] == stage["after"] or not known["actions"]:
        raise ValueError("package glibc stage differs from the measured table expressions")
    return dict(ctype_sites=sum(known["actions"].values()), ctype_gain=known["raw_pointer_types_removed"],
                ctype_oracles=checked())


@census_scanners()
def cold(control, parent_folder, store, *, include_basename=False, reuse=()):
    checked()
    parent = read(parent_folder / "pilot.json")
    key = parent["archive"]
    if (digest(parent_folder / Path(key).name) != parent["candidate_sha256"]
            or parent["control_sha256"] != read(control)["source_library_sha256"][key]):
        raise ValueError("unexpected glibc compiler parent")
    known = reviewed(key, control)
    stages = {}
    if include_basename:
        from qualify_gnulib_basename import ORACLE, RANK as PATH_RANK
        from gnulib_basename import checked_oracle
        checked_oracle(ORACLE)
        stages[BASENAME] = read(PATH_RANK)["archives"][key]["facts"]
    stages[CTYPE_VALUES] = known
    inherited = traversal_facts(parent)
    if any(name in inherited and inherited[name] != facts for name,facts in stages.items()):
        raise ValueError("selected parent contains a different checked table or path implementation")
    missing = [name for name in stages if name not in inherited]
    if not missing:
        return parent_folder
    expected = build(control, key, parent, missing)
    facts = traversal_facts(expected)
    if any(facts.get(name) != stage for name,stage in stages.items()) or not preserves_traversals(parent, expected):
        raise ValueError("staged archive differs from the independently measured expressions")
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + expected["candidate_sources_sha256"][:16])
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.exists():
            build(control, key, parent, missing, folder, reuse=reuse)
        if read(folder / "pilot.json") != dict(expected, candidate_sha256=digest(folder / Path(key).name)):
            raise ValueError("cold glibc archive differs from its compiler replay")
    return folder


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "parent", "store"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--include-basename", action="store_true")
    cli.add_argument("--reuse", action="append", type=Path, default=[])
    args = cli.parse_args()
    print(cold(args.control, args.parent, args.store, include_basename=args.include_basename, reuse=args.reuse))
