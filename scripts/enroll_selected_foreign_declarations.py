#!/usr/bin/env python3
"""Enroll a locally linked group of rustc-confirmed private declaration removals."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path

from build_current_foreign_declarations import SCANNER
from qualify_projected_archives import checked_executable
from select_ffi_literal_batch import save_recount
from verify_unused_type_rebase import ROOT, digest, read


def enroll(control, previous, group, output):
    original = read(previous)
    if original["parent_link_sha256"] != digest(control):
        raise ValueError("different release for the declaration source selection")
    linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
    selected, gains = original["archives"].copy(), {}
    for key, item in linked.items():
        row = item["pilot"]
        facts = row.get("selected_foreign_declarations")
        if facts is None:
            continue
        folder = ROOT / item["directory"]
        if (row != read(folder / "pilot.json") or row["candidate_sha256"] != digest(folder / Path(key).name)
                or facts["scanner_source_sha256"] != digest(SCANNER)
                or facts["declarations_removed"] != sum(map(len, facts["ranges"].values()))):
            raise ValueError("foreign declaration receipt or compiler archive changed")
        parent = selected.get(key, {}).get("pilot")
        if parent != row["foreign_declaration_parent"]:
            continue
        gain = row["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0)
        if gain != facts["raw_pointer_types_removed"] or gain <= 0:
            raise ValueError("foreign declaration gain differs from the compiler diagnostic selection")
        selected[key] = item
        gains[key] = dict(gain=gain, declarations=facts["declarations_removed"],
                          candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(folder / "pilot.json"))
    return save_recount(control, previous, output, original, selected, gains,
                        dict(linked_commands_sha256=digest(group / "verified.json"), binary_sha256=commands["binary_sha256"],
                             canonical_comparisons=commands["comparisons"]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "group", "output"):
        cli.add_argument(name, type=Path)
    a = cli.parse_args()
    enroll(a.control, a.previous, a.group, a.output)
