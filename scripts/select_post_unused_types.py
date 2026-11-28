#!/usr/bin/env python3
"""Verify ranked dead C-layout groups after a selected source transformation."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path

from build_ffi_cohort import UNUSED_LAYOUTS
from build_unused_c_types import SELECTOR
from qualify_ffi_cohort import namespace_available
from select_ffi_literal_batch import save_recount
from verify_unused_type_rebase import ROOT, digest, read


def select(control, previous, batch_parent, ranking, folders, output):
    base, snapshot, rank = read(previous), read(batch_parent), read(ranking)
    if (not digest(control) == base["parent_link_sha256"] == snapshot["parent_link_sha256"] == rank["link_sha256"]
            or rank["compiler_selection_sha256"] != digest(batch_parent) or rank["scanner_sha256"] != digest(SELECTOR)):
        raise ValueError("unused-type ranking or compiler selection changed")
    selected, replaced = base["archives"].copy(), {}
    seen = set()
    for folder in folders:
        path = folder / "pilot.json"
        row = read(path)
        key = row["archive"]
        if key in seen:
            raise ValueError(f"duplicate archive {key}")
        seen.add(key)
        ranked = rank["archives"][key]
        old = snapshot["archives"].get(key, {}).get("pilot")
        if row["ffi_order"] != [UNUSED_LAYOUTS] or row.get("ffi_parent") != old:
            raise ValueError(f"unexpected compiler source transformation for {key}")
        stage = row["ffi_passes"][UNUSED_LAYOUTS]
        facts = stage["facts"]
        gain = facts["raw_pointer_types_removed"]
        if (not 0 < gain == row["raw_pointer_types_removed"] - (old or {}).get("raw_pointer_types_removed", 0)
                or rank["scanner_sha256"] != facts["scanner_sha256"] or any(ranked[k] != v for k,v in facts.items())
                or ranked["parent_sources_sha256"] != stage["before"]
                or not ranked["candidate_sources_sha256"] == stage["after"] == row["candidate_sources_sha256"]
                or ranked["control_sha256"] != row["control_sha256"] or digest(folder / Path(key).name) != row["candidate_sha256"]):
            raise ValueError(f"cold compiler receipt differs from the independent layout ranking for {key}")
        if selected.get(key, {}).get("pilot") != old:
            continue
        if row["candidate_sha256"] != row["control_sha256"] and not namespace_available(key, row):
            continue
        selected[key] = dict(directory=str(folder.resolve().relative_to(ROOT)), pilot=row)
        replaced[key] = dict(gain=gain, removed_declarations=facts["removed_declarations"],
                             candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(path))
    return save_recount(control, previous, output, base, selected, replaced,
                        dict(unused_type_ranking_sha256=digest(ranking), batch_selection_sha256=digest(batch_parent)))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "previous", "batch_parent", "ranking", "output"):
        cli.add_argument(key, type=Path)
    cli.add_argument("folders", nargs="+", type=Path)
    args = cli.parse_args()
    proof = select(args.control, args.previous, args.batch_parent, args.ranking, args.folders, args.output)
    print(proof["counts"]["all"]["after"] if proof else "no compatible new unused-type groups")
