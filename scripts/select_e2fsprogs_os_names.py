#!/usr/bin/env python3
"""Enroll the four E2fsprogs lookups after checking the cold archive and its C ABI comparison."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
from pathlib import Path

from build_ffi_cohort import BOUNDED_CMSG, E2FS_OS_NAMES
from e2fsprogs_os_names import CANONICAL, HELPER
from qualify_e2fsprogs_os_names import verify_lookup
from select_ffi_literal_batch import save_recount
from verify_unused_type_rebase import ROOT, digest, read


def select(control, previous, ledger, output):
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("E2fsprogs lookups require the selected compiler control")
    selected, replaced = base["archives"].copy(), {}
    records = read(ledger)["verified"]
    for key, entry in records.items():
        folder = ROOT / entry["directory"]
        pilot = read(folder / "pilot.json")
        actual = digest(folder / Path(key).name)
        if (Path(key).parts[2] != "e2fsprogs-1.47.4" or entry["archive"] != key or pilot["archive"] != key
                or pilot["candidate_sha256"] != actual or entry["archive_sha256"] != actual
                or entry["pilot_sha256"] != digest(folder / "pilot.json")):
            raise ValueError(f"E2fsprogs compiler inputs or archive differ for {key}")
        report = folder.parent / (Path(key).stem + "-abi.json")
        abi = read(report)
        parent = pilot["ffi_parent"]
        stages = pilot["ffi_passes"]
        if (digest(report) != entry["abi_sha256"] or abi["comparisons"] != entry["canonical_comparisons"]
                or E2FS_OS_NAMES not in pilot["ffi_order"]
                or pilot["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"] != entry["additional_pointer_types"]):
            raise ValueError(f"E2fsprogs source or lookup comparison differs for {key}")
        lookup = stages[E2FS_OS_NAMES]["facts"]
        if (lookup["helper_sha256"] != digest(HELPER) or lookup["canonical_sha256"] != CANONICAL
                or lookup["raw_pointer_types_removed"] <= 0):
            raise ValueError(f"E2fsprogs translated lookup differs from the tested helper for {key}")
        verify_lookup(control, actual, abi)
        if BOUNDED_CMSG in stages:
            from bounded_cmsg_next import checked_oracle
            if entry["cmsg"] != checked_oracle(stages[BOUNDED_CMSG]["facts"]):
                raise ValueError(f"E2fsprogs ancillary oracle differs for {key}")
        old = selected.get(key, {}).get("pilot")
        if old != parent and (not old or old["candidate_sources_sha256"] not in {s["after"] for s in stages.values()}):
            continue
        gain = pilot["raw_pointer_types_removed"] - old["raw_pointer_types_removed"]
        if gain <= 0:
            continue
        selected[key] = dict(pilot=pilot, directory=entry["directory"])
        replaced[key] = dict(gain=gain, pilot_sha256=entry["pilot_sha256"], canonical_comparisons=abi["comparisons"],
                             abi_sha256=entry["abi_sha256"], candidate_sha256=actual)
    return save_recount(control, previous, output, base, selected, replaced, {"os_lookup_ledger_sha256": digest(ledger)})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "previous", "ledger", "output"):
        cli.add_argument(key, type=Path)
    args = cli.parse_args()
    proof = select(args.control, args.previous, args.ledger, args.output)
    print(proof["counts"]["all"]["after"] if proof else "no compatible new E2fsprogs lookup archives")
