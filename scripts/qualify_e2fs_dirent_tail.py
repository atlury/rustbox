#!/usr/bin/env python3
"""Build and qualify bounded directory walkers on top of the selected E2fsprogs compiler sources."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
import fcntl
from pathlib import Path

from build_ffi_cohort import BOUNDED_CMSG, E2FS_DIRENT_TAIL, E2FS_DX_COUNTLIMIT, LEAF_LAYOUTS, SOCKET_LAYOUTS, UNUSED_LAYOUTS, NoReduction, build
from qualify_ffi_cohort import remaining_passes
from qualify_projected_archives import checked_executable
from qualify_unused_type_batch import e2fs_engine
from select_ffi_literal_batch import save_recount
from test_e2fs_dirent_tail import ABI, FIXTURE, HELPER, SOURCE_SHA256
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/e2fsprogs-dirent-tail-oracle.json"


@census_scanners()
def rank(control, previous, *, dx_countlimit=False):
    target = E2FS_DX_COUNTLIMIT if dx_countlimit else E2FS_DIRENT_TAIL
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("directory ranking uses another compiler control")
    archives = {}
    for key in read(control)["source_library_sha256"]:
        if Path(key).parts[2] != "e2fsprogs-1.47.4" or not key.endswith("_audit.a"):
            continue
        parent = base["archives"].get(key, {}).get("pilot")
        if not remaining_passes(parent, [target]):
            continue
        try:
            row = build(control, key, parent, [target])
        except NoReduction:
            continue
        stage = row["ffi_passes"][target]
        facts = stage["facts"]
        archives[key] = dict(facts, engine=e2fs_engine(key, row), parent_sources_sha256=stage["before"],
                             candidate_sources_sha256=stage["after"])
    return dict(control_sha256=digest(control), selection_sha256=digest(previous), archives=archives,
                matching_modules=sum(len(v["modules"]) for v in archives.values()),
                pointer_types=sum(v["raw_pointer_types_removed"] for v in archives.values()))


def check_oracle(*, dx_countlimit=False):
    path, abi, helper, fixture = ORACLE, ABI, HELPER, FIXTURE
    cases, statuses = 268580, 4
    if dx_countlimit:
        path = ORACLE.with_name("e2fsprogs-dx-countlimit-oracle.json")
        abi, helper = ABI.with_name("dx_countlimit_abi.rs"), HELPER.with_name("dx_countlimit.rs")
        fixture = FIXTURE.with_name("e2fsprogs-dx-countlimit")
        cases, statuses = 22400, 3
    report = read(path)
    pins = dict(canonical_sha256=SOURCE_SHA256, helper_sha256=digest(helper), abi_sha256=digest(abi),
                fixture_sha256=digest(fixture / "compare.c"), probe_sha256=digest(fixture / "probe.rs"))
    compilers = report["compilers"]
    if (any(report[k] != v for k, v in pins.items()) or
            set(compilers) != {r + "/" + cc for r in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang-18")} or
            any(not (v["compared"] == v["memcheck"] == sum(v["status_totals"]) == cases and
                     len(v["status_totals"]) == statuses and min(v["status_totals"]) > 0) for v in compilers.values())):
        raise ValueError("directory walker differs from its canonical C and Memcheck fixtures")
    return digest(path)


def cold(control, previous, key, store):
    check_oracle()
    selected = read(previous)
    if selected["parent_link_sha256"] != digest(control):
        raise ValueError("unexpected E2fsprogs compiler control")
    parent = selected["archives"].get(key, {}).get("pilot")
    order = remaining_passes(parent, [LEAF_LAYOUTS, E2FS_DIRENT_TAIL, BOUNDED_CMSG, SOCKET_LAYOUTS])
    if E2FS_DIRENT_TAIL not in order:
        raise ValueError("directory walker already present")
    order.append(UNUSED_LAYOUTS)
    return cold_walker(control, key, parent, store, order, E2FS_DIRENT_TAIL, 13)


def cold_dx(control, parent_dir, store):
    check_oracle(dx_countlimit=True)
    parent = read(parent_dir / "pilot.json")
    key = parent["archive"]
    if digest(parent_dir / Path(key).name) != parent["candidate_sha256"]:
        raise ValueError("directory-index parent archive differs from its cold receipt")
    if not remaining_passes(parent, [E2FS_DX_COUNTLIMIT]):
        raise ValueError("directory-index reader already present")
    return cold_walker(control, key, parent, store, [E2FS_DX_COUNTLIMIT], E2FS_DX_COUNTLIMIT, 9)


def cold_walker(control, key, parent, store, order, target, expected_gain):
    expected = build(control, key, parent, order)
    facts = expected["ffi_passes"][target]["facts"]
    if len(facts["modules"]) != 1 or facts["raw_pointer_types_removed"] != expected_gain:
        raise ValueError("expected one compiler-selected directory walker")
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + expected["candidate_sources_sha256"][:16])
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.exists():
            build(control, key, parent, order, folder)
        if read(folder / "pilot.json") != dict(expected, candidate_sha256=digest(folder / Path(key).name)):
            raise ValueError("cold directory-walker archive differs from source replay")
    return folder


def enroll(control, previous, group, output, images=None):
    oracle = check_oracle()
    elf = group / "linked/rustbox"
    inputs, commands = checked_executable(control, group / "selection.json", group / "verified.json", elf)
    base = read(previous)
    if (base["parent_link_sha256"] != digest(control) or
            not {"e2fsprogs-gcc", "e2fsprogs-clang"} <= commands["suites"].keys()):
        raise ValueError("expected both canonical E2fsprogs command suites")
    selected, replacements = base["archives"].copy(), {}
    provenance = dict(oracle_sha256=oracle, linked_commands_sha256=digest(group / "verified.json"))
    names = {Path(key).name for key, item in inputs.items() if E2FS_DIRENT_TAIL in item["pilot"].get("ffi_order", ())}
    if {"libdebugfs_audit.a", "libe2fsck_audit.a"} <= names:
        baseline = read(ROOT / "evidence/e2fsprogs-dirent-tail-images-control.json")
        report = read(images) if images else {}
        if (report.get("binary_sha256") != digest(elf) or report.get("comparisons") != 32 or
                set(report.get("profiles", ())) != set(baseline["profiles"]) or
                report["driver_sha256"] != digest(ROOT / "scripts/test_e2fs_directory_commands.py") or
                any(report[k] != baseline[k] for k in ("driver_sha256", "canonical_sha256", "comparisons")) or
                any(len(v["commands"]) != 4 for v in report["profiles"].values())):
            raise ValueError("missing debugfs and e2fsck image comparisons on the selected executable")
        provenance["directory_images_sha256"] = digest(images)
    for key, item in inputs.items():
        row = item["pilot"]
        stage = row.get("ffi_passes", {}).get(E2FS_DIRENT_TAIL)
        if not stage:
            continue
        folder = ROOT / item["directory"]
        facts = stage["facts"]
        if (Path(key).parts[2] != "e2fsprogs-1.47.4" or facts["canonical_sha256"] != SOURCE_SHA256 or
                facts["helper_sha256"] != digest(HELPER) or facts["abi_sha256"] != digest(ABI) or
                len(facts["modules"]) != 1 or facts["raw_pointer_types_removed"] != 13 or
                read(folder / "pilot.json") != row or digest(folder / Path(key).name) != row["candidate_sha256"]):
            raise ValueError(f"invalid E2fsprogs archive or tested walker for {key}")
        old = selected.get(key, {}).get("pilot")
        if old != row.get("ffi_parent") and (not old or old["candidate_sources_sha256"] not in
                                             {p["after"] for p in row["ffi_passes"].values()}):
            continue
        gain = row["raw_pointer_types_removed"] - (old["raw_pointer_types_removed"] if old else 0)
        if gain > 0:
            selected[key] = item
            replacements[key] = dict(gain=gain, candidate_sha256=row["candidate_sha256"],
                                     pilot_sha256=digest(folder / "pilot.json"))
    return save_recount(control, previous, output, base, selected, replacements, provenance)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    ranking = sub.add_parser("rank")
    compile_one = sub.add_parser("cold")
    index = sub.add_parser("dx-cold")
    for name in ("control", "parent_dir", "store"):
        index.add_argument(name, type=Path)
    select = sub.add_parser("enroll")
    for parser in (ranking, compile_one, select):
        parser.add_argument("control", type=Path)
        parser.add_argument("previous", type=Path)
    ranking.add_argument("output", type=Path)
    ranking.add_argument("--dx-countlimit", action="store_true")
    compile_one.add_argument("archive")
    compile_one.add_argument("store", type=Path)
    select.add_argument("group", type=Path)
    select.add_argument("output", type=Path)
    select.add_argument("--images", type=Path)
    args = cli.parse_args()
    if args.mode == "rank":
        write_result(args.output, rank(args.control, args.previous, dx_countlimit=args.dx_countlimit))
    elif args.mode == "dx-cold":
        print(cold_dx(args.control, args.parent_dir, args.store))
    elif args.mode == "cold":
        print(cold(args.control, args.previous, args.archive, args.store))
    else:
        proof = enroll(args.control, args.previous, args.group, args.output, args.images)
        print(proof["counts"]["all"]["after"] if proof else "no compatible directory-walker archives")
