#!/usr/bin/env python3
"""Cold-build the selected Coreutils documentation tables and enroll exact compiler inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess

from build_ffi_cohort import CTYPE_VALUES, DEAD_BLOCKS, HELP_NODES, OPTION_BOUNDS, UNUSED_LAYOUTS, build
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


def option_order(parent, *, ctype=False):
    from qualify_ffi_cohort import remaining_passes
    if ctype and not remaining_passes(parent, [OPTION_BOUNDS]):
        return [CTYPE_VALUES]
    order = remaining_passes(parent, [HELP_NODES, DEAD_BLOCKS, OPTION_BOUNDS])
    return [*order, *([CTYPE_VALUES] if ctype else []), UNUSED_LAYOUTS]


def option_facts(row):
    from test_coreutils_option_bounds import CANONICAL as OPTION_CANONICAL, HELPER as OPTION_HELPER, TEST as OPTION_TEST, CASES as OPTION_CASES
    from rank_dead_pointer_blocks import SCANNER
    ref = ROOT / "evidence/coreutils-option-bounds-oracle.json"
    proof = read(ref)
    profiles = {compiler + "/" + cc for compiler in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang-18")}
    if (set(proof["compilers"]) != profiles or any(x != dict(locales={"C":OPTION_CASES, "C.UTF-8":OPTION_CASES},
            memcheck=OPTION_CASES) for x in proof["compilers"].values()) or proof["helper_sha256"] != digest(OPTION_HELPER)
            or proof["canonical_sha256"] != OPTION_CANONICAL or proof["probe_sha256"] != digest(OPTION_TEST/"probe.rs")
            or proof["driver_sha256"] != digest(OPTION_TEST/"compare.c")):
        raise ValueError("bounded option formatter differs from its canonical oracle")
    order = row["ffi_order"]
    stages = row["ffi_passes"]
    parent = row.get("ffi_parent")
    if order != option_order(parent, ctype=CTYPE_VALUES in order) or OPTION_BOUNDS not in order:
        raise ValueError("unexpected bounded Coreutils help passes")
    before = (parent or {}).get("candidate_sources_sha256", row["parent_sources_sha256"])
    for name in order:
        if stages[name]["before"] != before:
            raise ValueError("Coreutils compiler source stages do not connect")
        before = stages[name]["after"]
    gain = sum(stages[name]["facts"]["raw_pointer_types_removed"] for name in order)
    if before != row["candidate_sources_sha256"] or gain != row["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0):
        raise ValueError("Coreutils source counts or final source digest differ")
    bounded = stages[OPTION_BOUNDS]["facts"]
    if (not bounded["modules"] or bounded["canonical_sha256"] != OPTION_CANONICAL or bounded["helper_sha256"] != digest(OPTION_HELPER)
            or sum(m["pointer_types"] for m in bounded["modules"].values()) != bounded["raw_pointer_types_removed"]):
        raise ValueError("bounded option traversal differs from the checked algorithm")
    layout = stages[UNUSED_LAYOUTS]["facts"]
    if layout["scanner_sha256"] != digest(SELECTOR):
        raise ValueError("unexpected trailing unused-layout scanner")
    dead = stages.get(DEAD_BLOCKS, {}).get("facts")
    if dead and (dead["scanner_sha256"] != digest(SCANNER) or sum(m["pointer_types"] for m in dead["modules"].values()) != dead["raw_pointer_types_removed"]):
        raise ValueError("incorrect constant-branch pass")
    lookup = stages.get(HELP_NODES, {}).get("facts")
    if lookup and (lookup["helper_sha256"] != digest(HELPER) or lookup["canonical_function_sha256"] != CANONICAL
            or sum(lookup["modules"].values()) != lookup["raw_pointer_types_removed"]):
        raise ValueError("incorrect GNU documentation lookup")
    result = dict(lookups=len(lookup["modules"]) if lookup else 0, lookup_gain=lookup["raw_pointer_types_removed"] if lookup else 0,
                option_modules=len(bounded["modules"]), option_gain=bounded["raw_pointer_types_removed"], option_oracle_sha256=digest(ref),
                constant_branch_gain=dead["raw_pointer_types_removed"] if dead else 0, layout_gain=layout["raw_pointer_types_removed"],
                additional_pointer_types=gain)
    if CTYPE_VALUES in order:
        from qualify_glibc_ctype_values import checked_stage
        result.update(checked_stage(row))
    return result


def facts(row):
    if row["ffi_order"] == [CTYPE_VALUES]:
        from qualify_glibc_ctype_values import checked_stage
        stage = row["ffi_passes"][CTYPE_VALUES]
        parent = row["ffi_parent"]
        result = checked_stage(row)
        if (stage["before"] != parent["candidate_sources_sha256"] or stage["after"] != row["candidate_sources_sha256"]
                or row["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"] != result["ctype_gain"]):
            raise ValueError("Coreutils table replacement differs from its parent source or count")
        return dict(**result, additional_pointer_types=result["ctype_gain"])
    if OPTION_BOUNDS in row["ffi_order"]:
        return option_facts(row)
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


def qualify(control, selection, key, store, *, option_bounds=False, ctype=False):
    base = read(selection)
    if digest(control) != base["parent_link_sha256"] or not batch_name(key) or Path(key).parts[2] != "coreutils-9.12":
        raise ValueError("expected a registered Coreutils static archive on the pinned control")
    parent = base["archives"].get(key, {}).get("pilot")
    order = option_order(parent, ctype=ctype) if option_bounds else ORDER
    row = build(control, key, parent, order)
    info = facts(row)
    src = row["candidate_sources_sha256"]
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + src[:16])
    ref = oracle()
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.exists():
            build(control, key, parent, order, folder)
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


def batch(control, selection, keys, store, output, *, option_bounds=False, ctype_keys=()):
    pins = dict(control_sha256=digest(control), selection_sha256=digest(selection), keys=sorted(keys))
    if option_bounds:
        pins["bounded_option_text"] = True
    if ctype_keys:
        from test_portable_ctype_values import checked
        if not option_bounds or not set(ctype_keys) <= set(keys):
            raise ValueError("unexpected table archive in Coreutils option wave")
        pins.update(ctype_keys=sorted(ctype_keys), ctype_oracles=checked())
    if not keys or len(set(keys)) != len(keys):
        raise ValueError("duplicate or empty Coreutils archive selection")
    ledger = read(output) if output.is_file() else dict(inputs=pins, verified={}, failures={})
    if ledger["inputs"] != pins:
        raise ValueError("output belongs to a different Coreutils compiler selection")
    for key in keys:
        try:
            # Existing receipts replay their sources and archive digest before being reused.
            ledger["verified"][key] = qualify(control, selection, key, store, option_bounds=option_bounds, ctype=key in ctype_keys)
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
    for cmd in (cold, cohort):
        cmd.add_argument("--option-bounds", action="store_true", help="also bound option formatting and prune constant macro branches")
    enqueue = modes.add_parser("select")
    for arg in ("control", "selection", "ledger", "output"):
        enqueue.add_argument(arg, type=Path)
    args = cli.parse_args()
    if args.mode == "archive":
        write_result(args.receipt, qualify(args.control, args.selection, args.key, args.store, option_bounds=args.option_bounds))
    elif args.mode == "batch":
        raise SystemExit(0 if batch(args.control, args.selection, args.keys, args.store, args.ledger, option_bounds=args.option_bounds) else 1)
    else:
        proof = select(args.control, args.selection, args.ledger, args.output)
        print(proof["counts"]["all"]["after"] if proof else "no compatible new GNU Info lookups")
