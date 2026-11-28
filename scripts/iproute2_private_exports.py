"""Prune checked private exports on the final compiler inputs for an owned routing engine."""
# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path

from build_e2fsprogs_private_exports import source_edits
from check_cargo_private_inlines import ROOT, digest
from verify_unused_type_rebase import read

INVENTORY = ROOT/"evidence/iproute2-discarded-private-groups.json"


def checked_engine(control, key, parent):
    proof = read(INVENTORY)
    engine = Path(key).name.removeprefix("lib").removesuffix("_audit.a")
    entry = proof["engines"].get(engine, {})
    release = read(control)
    if (entry.get("archive") != key or digest(control) != proof["control_sha256"]
            or proof["elf_sha256"] != release["binary"]["sha256"]
            or entry["control_sha256"] != release["source_library_sha256"][key]
            or (parent and (parent["archive"] != key or parent["candidate_sha256"] != entry["control_sha256"]))
            or not entry["sites"].keys() <= set(release["iproute2_namespaced_symbols"][engine])):
        raise ValueError(f"routing engine {engine} does not match the mapped compiler archive")
    return engine


def substitute(crate, sources, engine):
    proof = read(INVENTORY)
    entry = proof["engines"][engine]
    sites = {n:proof["sites"][h] for n,h in entry["sites"].items()}
    # External harnesses exercise routing name tables directly for each archive.
    if any(Path(site["module"]).name == "rt_names.rs" for site in sites.values()):
        raise ValueError("routing lookup entrypoints must stay available to the archive oracles")
    changes, names = source_edits(crate,sources,None,sites,exact=False)
    functions = {n:entry["sites"][n] for n in names}
    stage = dict(engine=engine, inventory_sha256=digest(INVENTORY), functions=functions,
                 raw_pointer_types_removed=sum(s["pointer_types"] for s in names.values()))
    checked_stage(engine,stage)
    return changes, stage


def checked_stage(engine, stage):
    proof = read(INVENTORY)
    known = proof["engines"][engine]
    names = stage["functions"]
    if (not names or engine != stage["engine"] or stage["inventory_sha256"] != digest(INVENTORY)
            or any(known["sites"].get(n) != h for n,h in names.items())
            or stage["raw_pointer_types_removed"] != sum(proof["sites"][h]["pointer_types"] for h in names.values())):
        raise ValueError(f"incorrect discarded private functions for routing engine {engine}")
    return dict(inventory_sha256=stage["inventory_sha256"], functions=len(names),
                raw_pointer_types_removed=stage["raw_pointer_types_removed"])


def candidate_namespace(release, stages):
    expected = release["iproute2_namespaced_symbols"].copy()
    for engine,stage in stages.items():
        checked_stage(engine,stage)
        names = set(stage["functions"])
        if not names <= set(expected[engine]):
            raise ValueError(f"private routing export outside {engine}")
        expected[engine] = sorted(set(expected[engine])-names)
    return expected
