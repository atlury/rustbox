#!/usr/bin/env python3
"""Recount the documentation lookup and newly unused C layouts on all selected Coreutils archives."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build_ffi_cohort import HELP_NODES, OPTION_BOUNDS, UNUSED_LAYOUTS, NoReduction, build
from verify_unused_type_rebase import digest, read, write_result


def rank(control, selection, jobs, *, option_bounds=False):
    previous = read(selection)
    release = read(control)
    if previous["parent_link_sha256"] != digest(control) or jobs < 1:
        raise ValueError("expected a matching compiler control and a positive worker count")
    keys = sorted(k for k in release["source_library_sha256"] if Path(k).suffix == ".a" and Path(k).parts[2:3] == ("coreutils-9.12",))
    def one(key):
        parent = previous["archives"].get(key, {}).get("pilot")
        order = [HELP_NODES, UNUSED_LAYOUTS]
        if option_bounds:
            from qualify_coreutils_help_nodes import option_order
            order = option_order(parent)
            if OPTION_BOUNDS not in order:
                return key, None
        try:
            row = build(control, key, parent, order)
        except NoReduction:
            return key, None
        if option_bounds:
            from qualify_coreutils_help_nodes import option_facts
            if not row["ffi_passes"][OPTION_BOUNDS]["facts"]["modules"]:
                return key, None
            info = option_facts(row)
            return key, dict(before_sha256=row["ffi_passes"][order[0]]["before"],
                             after_sha256=row["candidate_sources_sha256"], **info)
        lookup = row["ffi_passes"][HELP_NODES]
        cleanup = row["ffi_passes"][UNUSED_LAYOUTS]
        if not lookup["facts"]["modules"]:
            return key, None
        gain = row["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0)
        if gain != lookup["facts"]["raw_pointer_types_removed"] + cleanup["facts"]["raw_pointer_types_removed"]:
            raise ValueError(f"inconsistent combined source replay for {key}")
        return key, dict(before_sha256=lookup["before"], after_sha256=row["candidate_sources_sha256"],
                         help_nodes=lookup["facts"], unused_layouts=cleanup["facts"], additional_pointer_types=gain)
    with ThreadPoolExecutor(jobs) as pool:
        rows = {k:v for k,v in pool.map(one,keys) if v is not None}
    return dict(compiler_control_sha256=digest(control), compiler_selection_sha256=digest(selection),
                selected_pointer_types=previous["counts"]["all"]["after"], archives=rows,
                modules=sum(r["option_modules"] if option_bounds else len(r["help_nodes"]["modules"]) for r in rows.values()),
                **({"option_bounds": True} if option_bounds else {}),
                additional_pointer_types=sum(r["additional_pointer_types"] for r in rows.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for k in ("control", "selection", "output"):
        cli.add_argument(k, type=Path)
    cli.add_argument("--jobs", type=int, default=2)
    cli.add_argument("--option-bounds", action="store_true", help="measure option formatting together with compatible passes")
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection, args.jobs, option_bounds=args.option_bounds))
