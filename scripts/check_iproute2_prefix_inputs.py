#!/usr/bin/env python3
"""Predict the complete sources of the routing batch and check finished archives against them."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from build_iproute2_group_route_tables import transform as owned_tables
from check_cargo_private_inlines import digest
from check_e2fsprogs_dirhash_arrays import source_list_digest
from iproute2_prefix_match import checked_oracle, rewrite
from prune_private_inlines import POINTER
from qualify_iproute2_combined_names import write_result
from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import census_scanners


def inputs(control, selection, ranking):
    plan = json.loads(ranking.read_bytes())
    base = json.loads(selection.read_bytes())
    if plan["selection_sha256"] != digest(selection):
        raise ValueError("prefix ranking belongs to another source selection")
    planned = plan["archives"]
    originals = {key: {} for key in planned}
    projected = {key: {} for key in planned}
    layers = {key: {} for key in planned}

    def collect(archive, module, checksum, data):
        key, name = str(archive), str(module)
        if key not in planned:
            return
        prior = base["archives"].get(key, {}).get("pilot", {})
        token = checksum.hex()
        if name in originals[key]:
            raise ValueError(f"duplicate compiler input {key}/{name}")
        originals[key][name] = token
        new = data
        if name == planned[key]["module"]:
            if token != planned[key]["source_sha256"]:
                raise ValueError("ranked prefix module changed")
            new = rewrite(data)
            if new is None:
                raise ValueError("ranked prefix matcher disappeared")
            layer = "prefix_match"
        elif module.name == "rt_names.rs" and "group_helper_sha256" not in prior:
            new, _ = owned_tables(data)
            layer = "owned_tables"
        else:
            projected[key][name] = token
            return
        if layer in layers[key]:
            raise ValueError(f"duplicate {layer} in {key}")
        layers[key][layer] = len(POINTER.findall(data)) - len(POINTER.findall(new))
        projected[key][name] = sha256(new).hexdigest()

    with census_scanners():
        _, pinned = inspect_selection(control, selection, collect)
    rows = {}
    for key, changes in layers.items():
        prior = base["archives"].get(key, {}).get("pilot", {})
        parent_sha = source_list_digest(originals[key])
        if prior and prior["candidate_sources_sha256"] != parent_sha:
            raise ValueError("original engine differs from its selected compiler receipt")
        if (changes.get("prefix_match") != planned[key]["gain"] or
                ("owned_tables" in changes) != ("group_helper_sha256" not in prior)):
            raise ValueError(f"incomplete source replay for {key}")
        rows[key] = dict(selected_sources_sha256=parent_sha, final_sources_sha256=source_list_digest(projected[key]),
                         modules=len(originals[key]), gains=changes,
                         expected_total=prior.get("raw_pointer_types_removed", 0) + sum(changes.values()))
    return dict(selection_sha256=pinned, control_sha256=digest(control), ranking_sha256=digest(ranking), archives=rows)


def check_qualification(engines, name, pilot, qualification, control_sha):
    if qualification["archive"] != pilot or qualification["link_sha256"] != control_sha:
        raise ValueError(f"{name} canonical checks belong to another archive")
    checks = qualification.get("checks", {})
    required = {"group", "route", "prefix_match"}
    stages = {"protodown_helper_sha256": "protodown", "route_attr_readers": "attr_readers",
              "route_cmsg": "cmsg", "route_socket_layouts": "socket_layouts",
              "route_foreign_declarations": "foreign_declarations", "route_private_exports": "private_exports"}
    required.update(test for stage, test in stages.items() if stage in pilot)
    if not required.issubset(checks) or checks["prefix_match"] != checked_oracle(pilot["route_prefix_match"]):
        raise ValueError(f"{name} is missing its matching canonical checks")
    for test in required.intersection(("group", "route", "protodown")):
        path = engines / f"{name}-{test}.json"
        if checks[test]["report_sha256"] != digest(path):
            raise ValueError(f"{name} {test} comparison results changed")


def check_archives(report, ranking, engines, *, built_only=False, names=None):
    plan = json.loads(ranking.read_bytes())
    if (report["ranking_sha256"] != digest(ranking) or report["selection_sha256"] != plan["selection_sha256"]
            or not plan["archives"] or report["archives"].keys() != plan["archives"].keys()):
        raise ValueError("expected sources do not cover the complete pinned routing batch")
    archives = {}
    for key, expected in report["archives"].items():
        name = Path(key).name.removeprefix("lib").removesuffix("_audit.a")
        if names is not None and name not in names:
            continue
        folder = engines / name
        if built_only and not folder.exists():
            continue
        pilot = json.loads((folder / "pilot.json").read_bytes())
        if (pilot["archive"] != key or pilot["candidate_sources_sha256"] != expected["final_sources_sha256"]
                or pilot["raw_pointer_types_removed"] != expected["expected_total"]
                or pilot["compiler_selected_sources"] != expected["modules"]
                or pilot["route_prefix_match"]["raw_pointer_types_removed"] != plan["archives"][key]["gain"]
                or digest(folder / Path(key).name) != pilot["candidate_sha256"]):
            raise ValueError(f"{name} archive differs from its expected compiler inputs")
        if not built_only:
            qualification = json.loads((engines / (name + ".json")).read_bytes())
            check_qualification(engines, name, pilot, qualification, report["control_sha256"])
        archives[folder / Path(key).name] = pilot["candidate_sha256"]
    if names is not None and {p.parent.name for p in archives} != set(names):
        raise ValueError("requested engines are absent from the verified archives")
    return archives


def compare_inputs(previous, current):
    old, new = previous["archives"], current["archives"]
    if previous["control_sha256"] != current["control_sha256"]:
        raise ValueError("routing comparisons require the same control")
    reusable = []
    rebuild = {}
    for key, row in new.items():
        if old.get(key) == row:
            reusable.append(key)
        else:
            rebuild[key] = dict(previous=old[key]["final_sources_sha256"] if key in old else None, current=row["final_sources_sha256"],
                                projected_removals=sum(row["gains"].values()))
    return dict(reusable=sorted(reusable), rebuild=rebuild, absent_from_current_rank=sorted(old.keys() - new.keys()),
                previous_selection_sha256=previous["selection_sha256"],
                current_selection_sha256=current["selection_sha256"])


def reuse_qualified(previous, current, ranking, source, destination, names):
    if previous["control_sha256"] != current["control_sha256"] or source.resolve() == destination.resolve():
        raise ValueError("reuse requires a common compiler control and separate output directories")
    if names is None:
        matching = compare_inputs(previous, current)["reusable"]
        engines = [Path(key).name.removeprefix("lib").removesuffix("_audit.a") for key in matching]
        names = [name for name in engines if (source / (name + ".json")).is_file()]
    archives = check_archives(current, ranking, source, names=names)
    links = []
    for archive in archives:
        name = archive.parent.name
        pilot = json.loads((archive.parent / "pilot.json").read_bytes())
        key = pilot["archive"]
        if previous["archives"].get(key) != current["archives"][key]:
            raise ValueError(f"{name} has different compiler inputs after the selection change")
        links.extend([source / (name + ".json"), *sorted(source.glob(f"{name}-*.json")), archive.parent])
    destination.mkdir(parents=True, exist_ok=True)
    for path in links:
        target = destination / path.name
        if (target.exists() or target.is_symlink()) and target.resolve() != path.resolve():
            raise ValueError(f"{target} already belongs to another qualification")
    for path in links:
        target = destination / path.name
        try:
            target.symlink_to(os.path.relpath(path.resolve(), destination.resolve()))
        except FileExistsError:
            if target.resolve() != path.resolve():
                raise


def verify_reads(archives, result):
    from test_iproute2_prefix_bounds import CASES, FIXTURE, HEADER, HELPER

    driver = Path(__file__).with_name("test_iproute2_prefix_bounds.py")
    expected = {archive.name: checksum for archive, checksum in archives.items()}
    profiles = result["profiles"]
    if (profiles.keys() != expected.keys()
            or any(profile["cases"] != CASES or profile["input_sha256"] != expected[name]
                   for name, profile in profiles.items())
            or result["canonical_header_sha256"] != digest(HEADER)
            or result["helper_sha256"] != digest(HELPER) or result["fixture_sha256"] != digest(FIXTURE)
            or result["driver_sha256"] != digest(driver)):
        raise ValueError("memory checks do not cover the exact routing archives and fixture")


def check_reads(archives, output=None):
    if output and output.exists():
        verify_reads(archives, json.loads(output.read_bytes()))
        return
    if not archives:
        return
    profiles, pending = {}, {}
    for archive, checksum in archives.items():
        receipt = archive.parent / "prefix-read-bounds.json"
        try:
            result = json.loads(receipt.read_bytes())
            verify_reads({archive: checksum}, result)
        except (FileNotFoundError, KeyError, TypeError, ValueError):
            pending[archive] = checksum
        else:
            profiles.update(result["profiles"])
    if pending:
        command = [sys.executable, "-B", Path(__file__).with_name("test_iproute2_prefix_bounds.py")]
        for archive in sorted(pending):
            command.extend(["--archive", archive])
        result = json.loads(subprocess.check_output(command))
        verify_reads(pending, result)
        for archive in pending:
            single = {archive.name: result["profiles"][archive.name]}
            write_result(archive.parent / "prefix-read-bounds.json", dict(result, profiles=single))
        profiles.update(result["profiles"])
    if output:
        result = dict(result, profiles=profiles)
        verify_reads(archives, result)
        write_result(output, result)


def batch_progress(source_report, ranking, engines):
    report = json.loads(source_report.read_bytes())
    built = check_archives(report, ranking, engines, built_only=True)
    qualified = {}
    profiles = {}
    memory = {}
    for archive, checksum in built.items():
        name = archive.parent.name
        path = engines / (name + ".json")
        if path.exists():
            receipt = json.loads(path.read_bytes())
            check_qualification(engines, name, json.loads((archive.parent / "pilot.json").read_bytes()),
                                receipt, report["control_sha256"])
            qualified[name] = dict(archive_sha256=checksum, checks=receipt["checks"], qualification_sha256=digest(path))
        path = archive.parent / "prefix-read-bounds.json"
        if path.exists():
            memory = json.loads(path.read_bytes())
            verify_reads({archive: checksum}, memory)
            profiles.update(memory["profiles"])
    return dict(compiler_inputs_sha256=digest(source_report), qualified_engines=qualified,
                read_bounds=dict(memory, profiles=profiles))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    preview = modes.add_parser("preview")
    for field in ("control", "selection", "ranking"):
        preview.add_argument(field, type=Path)
    verify = modes.add_parser("check")
    early = modes.add_parser("check-built", help="run memory checks on available cold archives while command tests continue")
    progress = modes.add_parser("progress", help="print a verified checkpoint from the available engine and read checks")
    for parser in (verify, early, progress):
        for field in ("report", "ranking", "engines"):
            parser.add_argument(field, type=Path)
    verify.add_argument("--memcheck-output", type=Path, help="run or verify memory checks on the complete archive set")
    compare = modes.add_parser("compare", help="identify which qualified archives can carry to a new source selection")
    for field in ("previous", "report"):
        compare.add_argument(field, type=Path)
    reuse = modes.add_parser("reuse", help="carry completed engines with identical compiler inputs to a newer batch")
    for field in ("previous", "report", "ranking", "source", "destination"):
        reuse.add_argument(field, type=Path)
    reuse.add_argument("engines", nargs="*", help="default: all completed engines with identical compiler inputs")
    args = cli.parse_args()
    if args.mode == "preview":
        print(json.dumps(inputs(args.control, args.selection, args.ranking), indent=2, sort_keys=True))
    elif args.mode == "progress":
        print(json.dumps(batch_progress(args.report, args.ranking, args.engines), indent=2, sort_keys=True))
    elif args.mode == "compare":
        result = compare_inputs(json.loads(args.previous.read_bytes()), json.loads(args.report.read_bytes()))
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.mode == "reuse":
        reuse_qualified(json.loads(args.previous.read_bytes()), json.loads(args.report.read_bytes()),
                       args.ranking, args.source, args.destination, args.engines or None)
    else:
        report = json.loads(args.report.read_bytes())
        archives = check_archives(report, args.ranking, args.engines, built_only=args.mode == "check-built")
        if args.mode == "check-built":
            check_reads(archives)
        elif args.memcheck_output:
            check_reads(archives, args.memcheck_output)
        print(f"Verified {len(archives)} of {len(report['archives'])} routing archives")
