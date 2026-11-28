#!/usr/bin/env python3
"""Enroll fresh compiler-dead groups only on the same previously selected sources."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path

from build_closed_inlines import SOURCE
from qualify_ffi_cohort import namespace_available
from select_ffi_literal_batch import save_recount
from verify_unused_type_rebase import ROOT, digest, read


def select(control, previous, folders, output):
    base = read(previous)
    if digest(control) != base["parent_link_sha256"]:
        raise ValueError("private helper selection belongs to a different release")
    chosen = base["archives"].copy()
    replaced = {}
    seen = set()
    for folder in folders:
        row = read(folder / "pilot.json")
        key = row["archive"]
        if key in seen:
            raise ValueError(f"duplicate archive in private helper batch: {key}")
        seen.add(key)
        parent = row["closed_inline_parent"]
        facts = row["selected_closed_inlines"]
        gain = facts["raw_pointer_types_removed"]
        diagnostic_parent = parent["candidate_sources_sha256"] if parent else row["parent_sources_sha256"]
        if (row["candidate_sha256"] != digest(folder / Path(key).name)
                or facts["scanner_source_sha256"] != digest(SOURCE) or gain <= 0
                or row["diagnostic_sources_sha256"] != diagnostic_parent
                or row["raw_pointer_types_removed"] != (parent or {}).get("raw_pointer_types_removed", 0) + gain):
            raise ValueError(f"private helper compiler evidence differs for {key}")
        if chosen.get(key, {}).get("pilot") != parent:
            continue
        if row["candidate_sha256"] != row["control_sha256"] and not namespace_available(key, row):
            continue
        chosen[key] = dict(pilot=row, directory=str(folder.resolve().relative_to(ROOT)))
        replaced[key] = dict(gain=gain, private_helpers_removed=facts["private_helpers_removed"],
                             candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(folder / "pilot.json"))
    return save_recount(control, previous, output, base, chosen, replaced, {"closed_inline_scanner_sha256": digest(SOURCE)})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for flag in ("control", "previous", "output"):
        cli.add_argument(flag, type=Path)
    cli.add_argument("archives", nargs="+", type=Path)
    args = cli.parse_args()
    result = select(args.control, args.previous, args.archives, args.output)
    print(result["counts"]["all"]["after"] if result else "no compatible new private helper groups")
