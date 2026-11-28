#!/usr/bin/env python3
"""Fill outstanding cohort slots from independently compiled, source-replayed archive receipts."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import defaultdict
import fcntl
from pathlib import Path

from build_ffi_cohort import ranked_inputs
from qualify_ffi_cohort import compatible_selection, namespace_available, remaining_passes
from verify_unused_type_rebase import ROOT, digest, read, write_result


def proof_for(key, wanted, item, ancestors, folders, selection_hash):
    row = item["pilot"]
    while row and not remaining_passes(row, wanted):
        parent = row.get("ffi_parent")
        order = row.get("ffi_order", [])
        if order:
            for fingerprint, base in ancestors:
                if base.get(key, {}).get("pilot") != parent:
                    continue
                for folder in folders:
                    archive = folder / Path(key).name
                    pilot = folder / "pilot.json"
                    if not archive.is_file() or read(pilot) != row:
                        continue
                    if row["archive"] != key or digest(archive) != row["candidate_sha256"]:
                        raise ValueError(f"retained cold build differs from its selected archive: {key}")
                    if row["control_sha256"] != item["pilot"]["control_sha256"]:
                        raise ValueError(f"retained cold build has a different compiler control: {key}")
                    if row["control_sha256"] != row["candidate_sha256"] and not namespace_available(key, row):
                        continue
                    totals = {name: row["ffi_passes"][name]["facts"]["raw_pointer_types_removed"] for name in order}
                    gain = row["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0)
                    if gain <= 0 or gain != sum(totals.values()):
                        raise ValueError(f"FFI source delta differs from its stages: {key}")
                    result = dict(directory=str(folder.resolve().relative_to(ROOT)), gain=gain, passes=totals,
                                  candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(pilot),
                                  reused_selection_sha256=selection_hash)
                    if fingerprint:
                        result["build_parent_sha256"] = fingerprint
                    return result
        row = parent or row.get("closed_inline_parent") or row.get("private_engine_exports", {}).get("compiler_parent")
    return None


def reuse(control, original, directory, selection, attestation, rankings, roots, apply):
    selected = compatible_selection(control, original, selection, allow_changed=True)
    selection_hash = digest(selection)
    witness = read(attestation)
    if witness["selection_sha256"] != selection_hash or witness["counts"] != selected["counts"]:
        raise ValueError("source attestation differs from the supplied selection")
    schedule_file = directory / "schedule.json"
    schedule = read(schedule_file)
    ranked = ranked_inputs(control, rankings)
    members = [key for group in schedule["cohorts"] for key in group]
    if (schedule["previous_selection_sha256"] != digest(original) or schedule["control_sha256"] != digest(control)
            or [digest(p) for p in rankings] != schedule["rankings_sha256"] or sorted(members) != sorted(ranked)):
        raise ValueError("rankings or original selection differ from the cohort schedule")
    ancestors = [(None, read(original)["archives"])]
    for saved in sorted((directory / "rebased").glob("*/parent.json")):
        sha = digest(saved)
        if sha != saved.parent.name:
            raise ValueError("rebased source manifest checksum differs from its directory")
        ancestors.append((sha, compatible_selection(control, original, saved, allow_changed=True)["archives"]))
    candidates = defaultdict(set)
    for key, item in selected["archives"].items():
        candidates[key].add(ROOT / item["directory"])
    for root in roots:
        for pilot in root.glob("*/pilot.json"):
            candidates[read(pilot)["archive"]].add(pilot.parent.resolve())
    result = dict(schedule_sha256=digest(schedule_file), selection_sha256=selection_hash,
                  source_attestation_sha256=digest(attestation), applied=apply, reused={}, busy_groups=[])
    for number, keys in enumerate(schedule["cohorts"], 1):
        receipt = directory / f"cohort-{number}.json"
        with receipt.with_suffix(".lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                result["busy_groups"].append(number)
                continue
            rows = read(receipt) if receipt.exists() else dict(schedule_sha256=digest(schedule_file), verified={}, unchanged={}, failures={})
            if rows["schedule_sha256"] != result["schedule_sha256"]:
                raise ValueError(f"cohort {number} belongs to a different schedule")
            changed = False
            for key in keys:
                if key in rows["verified"] or key in rows["unchanged"] or key not in selected["archives"]:
                    continue
                item = proof_for(key, ranked[key], selected["archives"][key], ancestors,
                                 sorted(candidates[key]), selection_hash)
                if item:
                    result["reused"][key] = dict(cohort=number, requested=list(ranked[key]), **item)
                    rows["verified"][key] = item
                    rows["failures"].pop(key, None)
                    changed = True
            if apply and changed:
                write_result(receipt, rows)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "original", "directory", "selection", "attestation", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--ranking", type=Path, action="append", required=True)
    parser.add_argument("--archive-root", type=Path, action="append", default=[])
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    result = reuse(args.control, args.original, args.directory, args.selection, args.attestation,
                   args.ranking, args.archive_root, args.apply)
    write_result(args.output, result)
    print(f"Matched {len(result['reused'])} cold archives. Busy groups: {result['busy_groups']}")
