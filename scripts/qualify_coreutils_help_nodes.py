#!/usr/bin/env python3
"""Cold-build the selected Coreutils documentation tables and enroll exact compiler inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess

from build_ffi_cohort import HELP_NODES, UNUSED_LAYOUTS, build
from build_unused_c_types import SELECTOR
from coreutils_help_node import HELPER, CANONICAL
from grouped_small_batches import batch_name
from select_ffi_literal_batch import save_recount
from test_coreutils_help_node import CASES, TEST
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORDER = [HELP_NODES, UNUSED_LAYOUTS]
REFERENCE = ROOT / "evidence/coreutils-help-node-oracle.json"


def oracle():
    proof = read(REFERENCE)
    profiles = {rust + "/" + cc for rust in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang-18")}
    if (set(proof["compilers"]) != profiles or any(r != dict(comparisons=CASES, memcheck=True) for r in proof["compilers"].values())
            or proof["canonical_function_sha256"] != CANONICAL or proof["helper_sha256"] != digest(HELPER)
            or proof["driver_sha256"] != digest(TEST / "compare.c") or proof["probe_sha256"] != digest(TEST / "probe.rs")):
        raise ValueError("Coreutils help lookup differs from its canonical comparison")
    return digest(REFERENCE)


def facts(row):
    a, b = (row["ffi_passes"][name] for name in ORDER)
    before = row.get("ffi_parent", {}).get("raw_pointer_types_removed", 0)
    gain = row["raw_pointer_types_removed"] - before
    x, y = a["facts"], b["facts"]
    if (row["ffi_order"] != ORDER or not x["modules"] or x["canonical_function_sha256"] != CANONICAL
            or x["helper_sha256"] != digest(HELPER) or y["scanner_sha256"] != digest(SELECTOR)
            or b["before"] != a["after"] or b["after"] != row["candidate_sources_sha256"]
            or sum(x["modules"].values()) != x["raw_pointer_types_removed"]
            or x["raw_pointer_types_removed"] + y["raw_pointer_types_removed"] != gain):
        raise ValueError("Coreutils help lookup or following layout stage differs from its source recount")
    return dict(lookups=len(x["modules"]), lookup_gain=x["raw_pointer_types_removed"],
                layout_gain=y["raw_pointer_types_removed"], additional_pointer_types=gain)


def qualify(control, selection, key, store):
    base = read(selection)
    if digest(control) != base["parent_link_sha256"] or not batch_name(key) or Path(key).parts[2] != "coreutils-9.12":
        raise ValueError("expected a registered Coreutils static archive on the pinned control")
    parent = base["archives"].get(key, {}).get("pilot")
    row = build(control, key, parent, ORDER)
    info = facts(row)
    src = row["candidate_sources_sha256"]
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + src[:16])
    ref = oracle()
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.exists():
            build(control, key, parent, ORDER, folder)
        candidate_sha = digest(folder / Path(key).name)
        if read(folder / "pilot.json") != dict(row, candidate_sha256=candidate_sha):
            raise ValueError("cold build differs from independent Coreutils compiler source replay")
    return dict(directory=str(folder.resolve().relative_to(ROOT)), archive=key, archive_sha256=candidate_sha, **info,
                pilot_sha256=digest(folder / "pilot.json"), oracle_sha256=ref)


def select(control, previous, ledger, output):
    base = read(previous)
    if digest(control) != base["parent_link_sha256"]:
        raise ValueError("lookup sources belong to another control")
    selected, replaced = base["archives"].copy(), {}
    ref = oracle()
    for key, result in read(ledger)["verified"].items():
        folder = ROOT / result["directory"]
        pilot = read(folder / "pilot.json")
        info = facts(pilot)
        if (not batch_name(key) or key != pilot["archive"] or key != result["archive"] or ref != result["oracle_sha256"]
                or result["pilot_sha256"] != digest(folder / "pilot.json") or any(result[k] != v for k,v in info.items())
                or result["archive_sha256"] != pilot["candidate_sha256"] or digest(folder / Path(key).name) != result["archive_sha256"]):
            raise ValueError(f"cold archive or documentation lookup differs for {key}")
        old = selected.get(key, {}).get("pilot")
        if old != pilot.get("ffi_parent"):
            continue
        selected[key] = dict(pilot=pilot, directory=result["directory"])
        replaced[key] = dict(gain=info["additional_pointer_types"], **result)
    return save_recount(control, previous, output, base, selected, replaced, dict(lookup_oracle_sha256=ref, lookup_ledger_sha256=digest(ledger)))


def batch(control, selection, keys, store, output):
    pins = dict(control_sha256=digest(control), selection_sha256=digest(selection), keys=sorted(keys))
    if not keys or len(set(keys)) != len(keys):
        raise ValueError("duplicate or empty Coreutils archive selection")
    ledger = read(output) if output.is_file() else dict(inputs=pins, verified={}, failures={})
    if ledger["inputs"] != pins:
        raise ValueError("output belongs to a different Coreutils compiler selection")
    for key in keys:
        try:
            # Existing receipts replay their sources and archive digest before being reused.
            ledger["verified"][key] = qualify(control, selection, key, store)
            ledger["failures"].pop(key, None)
        except (ValueError, OSError, subprocess.CalledProcessError) as error:
            ledger["verified"].pop(key, None)
            ledger["failures"][key] = str(error)
        write_result(output, ledger)
    return not ledger["failures"]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    cold = modes.add_parser("archive")
    for arg in ("control", "selection", "store", "receipt"):
        cold.add_argument(arg, type=Path)
    cold.add_argument("key")
    cohort = modes.add_parser("batch")
    for arg in ("control", "selection", "store", "ledger"):
        cohort.add_argument(arg, type=Path)
    cohort.add_argument("keys", nargs="+")
    enqueue = modes.add_parser("select")
    for arg in ("control", "selection", "ledger", "output"):
        enqueue.add_argument(arg, type=Path)
    args = cli.parse_args()
    if args.mode == "archive":
        write_result(args.receipt, qualify(args.control, args.selection, args.key, args.store))
    elif args.mode == "batch":
        raise SystemExit(0 if batch(args.control, args.selection, args.keys, args.store, args.ledger) else 1)
    else:
        proof = select(args.control, args.selection, args.ledger, args.output)
        print(proof["counts"]["all"]["after"] if proof else "no compatible new GNU Info lookups")
