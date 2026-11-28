#!/usr/bin/env python3
"""Recount FFI cleanups whose complete archive bytes match a previously selected multicall."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from build_scalar_alias_chains import receipt_scanner
from qualify_projected_archives import checked_executable
from qualify_unused_type_batch import plan
from verify_unused_type_rebase import ROOT, digest, read, write_result


def recount(control, previous, roots, output, tested=None, elf=None):
    release, original = read(control), read(previous)
    if original["parent_link_sha256"] != digest(control) or original["parent_binary_sha256"] != release["binary"]["sha256"]:
        raise ValueError("selection belongs to a different compiler control")
    if (tested is None) != (elf is None):
        raise ValueError("supply both the canonical command report and the physical executable")
    proof = {"previous_selection_sha256": digest(previous), "compiler_control_sha256": digest(control)}
    if tested:
        _, commands = checked_executable(control, previous, tested, elf)
        proof.update(tested_binary_sha256=commands["binary_sha256"], canonical_comparisons=commands["comparisons"],
                     tested_evidence_sha256=digest(tested))

    archives = {key: ROOT / item["directory"] for key, item in original["archives"].items()}
    selected = {}
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"missing cold-build directory {root}")
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            if not (receipt_scanner(row) or "ffi_passes" in row or "private_c_helper_scanner_sha256" in row):
                continue
            key = row["archive"]
            parent = original["archives"].get(key, {}).get("pilot", {})
            expected = release["source_library_sha256"].get(key)
            if (expected != row["control_sha256"] or row["candidate_sha256"] != parent.get("candidate_sha256", expected)
                    or (parent and row["parent_sources_sha256"] != parent["parent_sources_sha256"])):
                continue
            gain = row["raw_pointer_types_removed"] - parent.get("raw_pointer_types_removed", 0)
            if gain > selected.get(key, {}).get("gain", 0):
                archives[key] = path.parent
                selected[key] = dict(gain=gain, pilot_sha256=digest(path), archive_sha256=row["candidate_sha256"])
    if not selected:
        raise ValueError("no stronger FFI cleanups with the selected archive hashes")
    identical, changed = [], []
    for key, folder in archives.items():
        row = read(folder / "pilot.json")
        (identical if row["control_sha256"] == row["candidate_sha256"] else changed).append(folder)
    combined = plan(control, changed, extra_foreign=identical)
    for key, item in combined["archives"].items():
        parent = original["archives"].get(key)
        expected = parent["pilot"]["candidate_sha256"] if parent else release["source_library_sha256"][key]
        if item["pilot"]["candidate_sha256"] != expected or (key not in selected and item != parent):
            raise ValueError(f"replayed archive differs from the pinned selection for {key}")
    if combined["counts"]["all"]["after"] != original["counts"]["all"]["after"] - sum(v["gain"] for v in selected.values()):
        raise ValueError("full compiler census differs from the selected archive gains")
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        write_result(stage / "selection.json", combined)
        proof.update(identical_replacements=selected, counts=combined["counts"],
                     selection_sha256=digest(stage / "selection.json"))
        write_result(stage / "recount.json", proof)
        stage.rename(output)
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "previous", "output"):
        cli.add_argument(key, type=Path)
    cli.add_argument("roots", type=Path, nargs="+")
    cli.add_argument("--tested", type=Path)
    cli.add_argument("--elf", type=Path)
    args = cli.parse_args()
    report = recount(args.control, args.previous, args.roots, args.output, args.tested, args.elf)
    print(report["counts"]["all"]["after"])
