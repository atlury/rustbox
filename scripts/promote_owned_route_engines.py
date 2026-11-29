#!/usr/bin/env python3
"""Recount qualified owned routing tables with the selected declaration improvements intact."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from archive_selection_delta import pack
from grouped_owned_routes import archive_checks
from link_rustbox_multicall import IPROUTE2_PROGRAMS
from qualify_unused_type_batch import plan
from verify_unused_type_rebase import ROOT, digest, read, write_result


def extends_owned_tables(row, previous):
    if not previous or "group_helper_sha256" not in previous:
        return False
    extra = set()
    gain = 0
    if "protodown_helper_sha256" in row and "protodown_helper_sha256" not in previous:
        if row.get("protodown_pointer_types_removed") != 8:
            return False
        extra.update(("protodown_helper_sha256", "protodown_pointer_types_removed"))
        gain += 8
    if "route_stdio" in row and "route_stdio" not in previous:
        layout = row["route_stdio"]
        copies = layout["reexporting_modules"]
        if (not copies or len(set(copies)) != len(copies) or layout["provider"] in copies
                or 18 * len(copies) != layout["raw_pointer_types_removed"]
                or (not gain and layout["parent_sources_sha256"] != previous["candidate_sources_sha256"])):
            return False
        extra.add("route_stdio")
        gain += layout["raw_pointer_types_removed"]
    if "route_cmsg" in row and "route_cmsg" not in previous:
        from bounded_cmsg_next import checked_oracle
        iterator = row["route_cmsg"]
        checked_oracle(iterator)
        if not gain and iterator["parent_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_cmsg")
        gain += iterator["raw_pointer_types_removed"]
    if "route_closed_inlines" in row and "route_closed_inlines" not in previous:
        from build_closed_inlines import SOURCE
        stage = row["route_closed_inlines"]
        groups = stage["selected_closed_inlines"]
        if (groups["scanner_source_sha256"] != digest(SOURCE)
                or groups["private_helpers_removed"] != sum(map(len, groups["dead_sites"].values()))
                or groups["raw_pointer_types_removed"] < 0
                or "hidden_inline_diagnostics" not in stage
                or (not gain and stage["diagnostic_sources_sha256"] != previous["candidate_sources_sha256"])):
            return False
        extra.add("route_closed_inlines")
        gain += groups["raw_pointer_types_removed"]
    if "route_attr_readers" in row and "route_attr_readers" not in previous:
        from iproute2_attr_readers import checked_oracle
        readers = row["route_attr_readers"]
        checked_oracle(readers)
        if not gain and readers["parent_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_attr_readers")
        gain += readers["raw_pointer_types_removed"]
    if "route_unused_layouts" in row and "route_unused_layouts" not in previous:
        from build_unused_c_types import SELECTOR
        layouts = row["route_unused_layouts"]
        if (layouts["scanner_sha256"] != digest(SELECTOR) or layouts["raw_pointer_types_removed"] < 0
                or (not gain and layouts["parent_sources_sha256"] != previous["candidate_sources_sha256"])):
            return False
        extra.add("route_unused_layouts")
        gain += layouts["raw_pointer_types_removed"]
    if "route_socket_layouts" in row and "route_socket_layouts" not in previous:
        from qualify_socket_message_archives import checked_layout
        stage = row["route_socket_layouts"]
        checked_layout(stage)
        if not gain and stage["parent_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_socket_layouts")
        gain += stage["raw_pointer_types_removed"]
    if "route_private_exports" in row and "route_private_exports" not in previous:
        from iproute2_private_exports import checked_stage
        stage = row["route_private_exports"]
        checked_stage(Path(row["archive"]).name[3:-8],stage)
        if not gain and stage["parent_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_private_exports")
        gain += stage["raw_pointer_types_removed"]
    if "route_foreign_declarations" in row and "route_foreign_declarations" not in previous:
        from build_iproute2_group_route_tables import checked_foreign
        stage = row["route_foreign_declarations"]
        checked_foreign(stage)
        if not gain and stage["diagnostic_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_foreign_declarations")
        gain += stage["selected_foreign_declarations"]["raw_pointer_types_removed"]
    if "route_prefix_match" in row and "route_prefix_match" not in previous:
        from iproute2_prefix_match import checked_oracle
        stage = row["route_prefix_match"]
        checked_oracle(stage)
        if not gain and stage["parent_sources_sha256"] != previous["candidate_sources_sha256"]:
            return False
        extra.add("route_prefix_match")
        gain += stage["raw_pointer_types_removed"]
    changed = {"raw_pointer_types_removed", "candidate_sources_sha256", "candidate_module_sha256", "candidate_sha256"}
    return (gain > 0 and set(row) == set(previous) | extra
            and row["raw_pointer_types_removed"] == previous["raw_pointer_types_removed"] + gain
            and all(row[k] == previous[k] for k in previous.keys() - changed))


def promote(control, previous, trials, output):
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("routing archives require the selected compiler control")
    selected = base["archives"].copy()
    replacements = {}
    for name in IPROUTE2_PROGRAMS:
        result = trials / (name + ".json")
        if not result.is_file():
            continue
        qualification = read(result)
        row = qualification["archive"]
        key = row["archive"]
        directory = trials / name
        target = dict(directory=directory.resolve().relative_to(ROOT).as_posix(), pilot=row)
        old = selected.get(key, {}).get("pilot")
        if target == selected.get(key):
            continue
        if (qualification["link_sha256"] != digest(control) or Path(key).name != f"lib{name}_audit.a"
                or Path(key).parts[2] != "iproute2-7.3.0" or read(directory / "pilot.json") != row
                or row["candidate_sha256"] != digest(directory / Path(key).name)):
            raise ValueError(f"invalid qualified routing engine {name}")
        # A later declaration pass for this same engine needs its own combined
        # build before it can replace either source selection.
        if row.get("route_declaration_parent") != old and not extends_owned_tables(row, old):
            continue
        gain = row["raw_pointer_types_removed"] - (old["raw_pointer_types_removed"] if old else 0)
        if gain <= 0:
            continue
        selected[key] = target
        replacements[key] = dict(gain=gain, qualification_sha256=digest(result), candidate_sha256=row["candidate_sha256"])
    if not replacements:
        return None
    reports = archive_checks(dict(base, archives=selected))
    changed, identical = [], []
    for item in selected.values():
        row = item["pilot"]
        paths = identical if row["control_sha256"] == row["candidate_sha256"] else changed
        paths.append(ROOT / item["directory"])
    combined = plan(control, changed, extra_foreign=identical)
    if (combined["archives"] != selected
            or base["counts"]["all"]["after"] - combined["counts"]["all"]["after"] != sum(r["gain"] for r in replacements.values())):
        raise ValueError("full source census differs from the individual owned table gains")
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        selection = stage / "selection.json"
        write_result(selection, combined)
        write_result(stage / "delta.json", pack(previous.read_bytes(), selection.read_bytes()))
        proof = dict(compiler_control_sha256=digest(control), previous_selection_sha256=digest(previous),
                     selection_sha256=digest(selection), selection_delta_sha256=digest(stage / "delta.json"),
                     counts=combined["counts"], replacements=replacements, engine_comparisons=reports)
        write_result(stage / "source.json", proof)
        if output.exists():
            if any(digest(output / n) != digest(stage / n) for n in ("selection.json", "delta.json", "source.json")):
                raise ValueError("output already contains a different verified compiler selection")
        else:
            stage.rename(output)
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "previous", "trials", "output"):
        cli.add_argument(key, type=Path)
    a = cli.parse_args()
    result = promote(a.control, a.previous, a.trials, a.output)
    print(result["counts"]["all"]["after"] if result else "no newly qualified owned routing engines")
