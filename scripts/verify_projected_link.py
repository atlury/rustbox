#!/usr/bin/env python3
"""Bind a fresh physical multicall relink to the previously tested ELF and projected compiler census."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path

from preview_cargo_multicall import COMMAND_SHA
from verify_unused_type_rebase import digest, read, write_result


def verify(projection, control, selection, comparison, elf):
    witness, release, sources, linked = map(read, (projection, control, selection, comparison))
    if not (digest(control) == witness["projected_control_sha256"] == sources["parent_link_sha256"]
            == linked["parent_link_report_sha256"]):
        raise ValueError("relink control differs from the projected compiler control")
    if (digest(selection) != linked["selection_sha256"] or sources["counts"] != witness["counts"]
            or set(sources["archives"]) != set(witness["rebuilt_archives"]) | set(witness["identical_foreign_archives"])
            or linked["linker_command_sha256"] != COMMAND_SHA
            or linked["parent"]["sha256"] != release["binary"]["sha256"]
            or sources["parent_binary_sha256"] != release["binary"]["sha256"]
            or not (linked["candidate"]["sha256"] == digest(elf) == witness["candidate_binary_sha256"])):
        raise ValueError("fresh executable, archive set or compiler census differs from the qualified selection")
    for side, field in (("parent", "control_sha256"), ("candidate", "candidate_sha256")):
        expected = {key: row["pilot"][field] for key, row in sources["archives"].items()}
        if linked[side]["archive_sha256"] != expected:
            raise ValueError(f"wrong {side} archive hashes in physical link")
    return dict(projected_evidence_sha256=digest(projection), projected_control_sha256=digest(control),
                selection_sha256=digest(selection), link_comparison_sha256=digest(comparison),
                candidate_binary_sha256=digest(elf), binary_bytes=elf.stat().st_size,
                stripped_sha256=linked["candidate"]["stripped_sha256"], stripped_bytes=linked["candidate"]["stripped_bytes"],
                canonical_comparisons=witness["canonical_comparisons"], counts=sources["counts"], archives=len(sources["archives"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("projection", "control", "selection", "comparison", "elf", "output"):
        parser.add_argument(field, type=Path)
    args = vars(parser.parse_args())
    output = args.pop("output")
    write_result(output, verify(**args))
