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


def projected_commands(control, previous, projection, tested_control, tested_selection, tested, elf):
    inputs, commands = checked_executable(tested_control, tested_selection, tested, elf)
    witness = read(projection)
    release = read(control)
    original = read(previous)
    if (witness["projected_control_sha256"] != digest(control)
            or witness["counts"] != original["counts"]
            or witness["candidate_binary_sha256"] != digest(elf)
            or witness["canonical_comparisons"] != commands["comparisons"]
            or witness["tested_control_sha256"] != digest(tested_control)
            or witness["tested_selection_sha256"] != digest(tested_selection)
            or witness["tested_link_evidence_sha256"] != digest(tested)
            or set(witness["rebuilt_archives"]) != set(inputs)
            or set(original["archives"]) != set(inputs) | set(witness["identical_foreign_archives"])
            or release["source_library_sha256"] != read(tested_control)["source_library_sha256"]):
        raise ValueError("projection differs from the requested executable or compiler inputs")
    for key, item in original["archives"].items():
        control_hash = release["source_library_sha256"][key]
        expected = inputs.get(key, {}).get("pilot", {}).get("candidate_sha256", control_hash)
        if item["pilot"]["control_sha256"] != control_hash or item["pilot"]["candidate_sha256"] != expected:
            raise ValueError(f"projected archive differs from the physical link for {key}")
    return commands


def archive_candidates(control, roots, alternatives):
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"missing cold-build directory {root}")
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            if receipt_scanner(row) or "ffi_passes" in row or "private_c_helper_scanner_sha256" in row:
                yield path, row
    for manifest in alternatives:
        other = read(manifest)
        if other["parent_link_sha256"] != digest(control):
            raise ValueError("compatible archive selection uses a different compiler control")
        for key, item in other["archives"].items():
            path = (ROOT / item["directory"] / "pilot.json").resolve()
            if (not path.is_relative_to(ROOT / "work/analysis") or item["pilot"]["archive"] != key
                    or item["pilot"] != read(path)):
                raise ValueError(f"compatible selection differs from its cold receipt for {key}")
            yield path, item["pilot"]


def recount(control, previous, roots, output, tested=None, elf=None, *, projection=None, tested_control=None, tested_selection=None, alternatives=()):
    release, original = read(control), read(previous)
    if original["parent_link_sha256"] != digest(control) or original["parent_binary_sha256"] != release["binary"]["sha256"]:
        raise ValueError("selection belongs to a different compiler control")
    if (tested is None) != (elf is None):
        raise ValueError("supply both the canonical command report and the physical executable")
    proof = {"previous_selection_sha256": digest(previous), "compiler_control_sha256": digest(control)}
    if any((projection, tested_control, tested_selection)) and not all((projection, tested_control, tested_selection, tested)):
        raise ValueError("projected recount requires the original tested control, selection and canonical evidence")
    if alternatives:
        proof["compatible_selections_sha256"] = [digest(path) for path in alternatives]
    if tested:
        if projection:
            commands = projected_commands(control, previous, projection, tested_control, tested_selection, tested, elf)
            proof["projected_evidence_sha256"] = digest(projection)
        else:
            _, commands = checked_executable(control, previous, tested, elf)
        proof.update(tested_binary_sha256=commands["binary_sha256"], canonical_comparisons=commands["comparisons"],
                     tested_evidence_sha256=digest(tested))

    archives = {key: ROOT / item["directory"] for key, item in original["archives"].items()}
    selected = {}
    for path, row in archive_candidates(control, roots, alternatives):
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
    cli.add_argument("roots", type=Path, nargs="*")
    cli.add_argument("--compatible-selection", dest="alternatives", type=Path, action="append", default=[])
    cli.add_argument("--tested", type=Path)
    cli.add_argument("--elf", type=Path)
    for field in ("projection", "tested-control", "tested-selection"):
        cli.add_argument("--" + field, type=Path)
    args = cli.parse_args()
    report = recount(args.control, args.previous, args.roots, args.output, args.tested, args.elf,
                     projection=args.projection, tested_control=args.tested_control, tested_selection=args.tested_selection,
                     alternatives=args.alternatives)
    print(report["counts"]["all"]["after"])
