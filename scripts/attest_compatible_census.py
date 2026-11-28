#!/usr/bin/env python3
"""Bind an already replayed compiler census to a canonically tested ELF with identical archive inputs."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path

from qualify_ffi_cohort import compatible_selection
from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, digest, read, write_result


def attest(control, linked_selection, verification, elf, selection, census):
    linked, commands = checked_executable(control, linked_selection, verification, elf)
    selected = compatible_selection(control, linked_selection, selection)
    receipt = read(census)
    if (receipt["compiler_control_sha256"] != digest(control) or receipt["selection_sha256"] != digest(selection)
            or receipt["counts"] != selected["counts"]):
        raise ValueError("compiler census and selected sources differ")
    for key, item in selected["archives"].items():
        if linked.get(key) == item:
            continue
        directory = (ROOT / item["directory"]).resolve()
        row = item["pilot"]
        if (not directory.is_relative_to(ROOT / "work/analysis") or row != read(directory / "pilot.json")
                or row["candidate_sha256"] != digest(directory / Path(key).name)):
            raise ValueError(f"archive no longer matches the compiler census for {key}")
    return dict(compiler_control_sha256=digest(control), selection_sha256=digest(selection),
                linked_selection_sha256=digest(linked_selection), link_evidence_sha256=digest(verification),
                source_census_sha256=digest(census), binary_sha256=commands["binary_sha256"],
                canonical_comparisons=commands["comparisons"], counts=receipt["counts"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "linked_selection", "verification", "elf", "selection", "census", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, attest(args.control, args.linked_selection, args.verification, args.elf, args.selection, args.census))
