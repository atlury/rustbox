#!/usr/bin/env python3
"""Predict the complete sources of the routing batch and check finished archives against them."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from build_iproute2_group_route_tables import transform as owned_tables
from check_cargo_private_inlines import digest
from check_e2fsprogs_dirhash_arrays import source_list_digest
from iproute2_prefix_match import rewrite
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


def check_archives(report, ranking, engines, *, built_only=False):
    plan = json.loads(ranking.read_bytes())
    if (report["ranking_sha256"] != digest(ranking) or report["selection_sha256"] != plan["selection_sha256"]
            or not plan["archives"] or report["archives"].keys() != plan["archives"].keys()):
        raise ValueError("expected sources do not cover the complete pinned routing batch")
    archives = {}
    for key, expected in report["archives"].items():
        name = Path(key).name.removeprefix("lib").removesuffix("_audit.a")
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
            if qualification["archive"] != pilot or qualification["link_sha256"] != report["control_sha256"]:
                raise ValueError(f"{name} canonical checks belong to another archive")
        archives[folder / Path(key).name] = pilot["candidate_sha256"]
    return archives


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


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    preview = modes.add_parser("preview")
    for field in ("control", "selection", "ranking"):
        preview.add_argument(field, type=Path)
    verify = modes.add_parser("check")
    early = modes.add_parser("check-built", help="run memory checks on available cold archives while command tests continue")
    for parser in (verify, early):
        for field in ("report", "ranking", "engines"):
            parser.add_argument(field, type=Path)
    verify.add_argument("--memcheck-output", type=Path, help="run or verify memory checks on the complete archive set")
    args = cli.parse_args()
    if args.mode == "preview":
        print(json.dumps(inputs(args.control, args.selection, args.ranking), indent=2, sort_keys=True))
    else:
        report = json.loads(args.report.read_bytes())
        archives = check_archives(report, args.ranking, args.engines, built_only=args.mode == "check-built")
        if args.mode == "check-built":
            check_reads(archives)
        elif args.memcheck_output:
            check_reads(archives, args.memcheck_output)
        print(f"Verified {len(archives)} of {len(report['archives'])} routing archives")
