#!/usr/bin/env python3
"""Enroll cumulative FFI passes tested on a Linux multicall ELF into a compiler-source census."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter
from pathlib import Path

from qualify_projected_archives import checked_executable
from select_ffi_literal_batch import save_recount
from verify_unused_type_rebase import ROOT, digest, read


def pass_gains(candidate, prior):
    """Accumulate verified source edges only when they reach the actual selected parent."""
    from glibc_ctype_values import removes_table_reads
    counts = Counter()
    row = candidate
    while row != prior:
        if not row or not row.get("ffi_order"):
            return None
        parent = row["ffi_parent"]
        order, passes = row["ffi_order"], row["ffi_passes"]
        if len(order) != len(set(order)) or set(order) != passes.keys():
            raise ValueError("invalid order of compiled FFI passes")
        source = parent["candidate_sources_sha256"] if parent else row["parent_sources_sha256"]
        gains = {}
        for name in order:
            if passes[name]["before"] != source:
                raise ValueError(f"disconnected compiler source at {name}")
            source = passes[name]["after"]
            gains[name] = passes[name]["facts"]["raw_pointer_types_removed"]
        gain = row["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0)
        if source != row["candidate_sources_sha256"] or gain != sum(gains.values()) or gain < 0 or (gain == 0 and not removes_table_reads(passes)):
            raise ValueError("compiler gain or source hash differs from the composed receipts")
        counts.update(gains)
        row = parent
    return dict(counts) if counts else None


def enroll(control, previous, group, output):
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("compiler selection belongs to another release")
    linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
    selected = base["archives"].copy()
    gains = {}
    for key, item in linked.items():
        row = item["pilot"]
        if not row.get("ffi_order"):
            continue
        folder = ROOT / item["directory"]
        if row != read(folder / "pilot.json") or row["candidate_sha256"] != digest(folder / Path(key).name):
            raise ValueError(f"linked archive or cold receipt changed for {key}")
        prior = selected.get(key, {}).get("pilot")
        counts = pass_gains(row, prior)
        if counts is None:
            continue
        gain = sum(counts.values())
        selected[key] = item
        gains[key] = dict(gain=gain, passes=counts, candidate_sha256=row["candidate_sha256"],
                          pilot_sha256=digest(folder / "pilot.json"))
    return save_recount(control, previous, output, base, selected, gains,
                        dict(linked_commands_sha256=digest(group / "verified.json"),
                             binary_sha256=commands["binary_sha256"], canonical_comparisons=commands["comparisons"]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "group", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    enroll(args.control, args.previous, args.group, args.output)
