#!/usr/bin/env python3
"""Enroll compiled C-string or shared FILE layers that preserve the selected applet sources."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from archive_selection_delta import pack
from build_ffi_cohort import BOUNDED_CMSG, LEAF_LAYOUTS, NATIVE_LITERALS, LEGACY_LITERALS, STDIO_LAYOUT
from qualify_ffi_cohort import namespace_available
from qualify_unused_type_batch import plan
from verify_unused_type_rebase import ROOT, digest, read, write_result


def select(control, previous, batch_parent, results, output):
    base = read(previous)
    source = read(batch_parent)
    ledger = read(results)
    if (ledger["inputs"]["control_sha256"] != base["parent_link_sha256"] or digest(control) != base["parent_link_sha256"]
            or source["parent_link_sha256"] != digest(control) or ledger["inputs"]["selection_sha256"] != digest(batch_parent)):
        raise ValueError("literal batch and selected sources require the same compiler control")
    selected = base["archives"].copy()
    replaced = {}
    stdio = "stdio_ranking_sha256" in ledger["inputs"]
    if "leaf_ranking_sha256" in ledger["inputs"]:
        allowed, input_key = (LEAF_LAYOUTS,), "leaf_batch_inputs"
    elif stdio:
        allowed, input_key = (STDIO_LAYOUT,), "stdio_batch_inputs"
    else:
        allowed, input_key = (NATIVE_LITERALS, LEGACY_LITERALS), "literal_batch_inputs"
    for key, candidate in ledger["verified"].items():
        path = ROOT / candidate["directory"]
        row = read(path / "pilot.json")
        parent = source["archives"].get(key, {}).get("pilot")
        if (row["archive"] != key or row.get("ffi_parent") != parent or digest(path / "pilot.json") != candidate["pilot_sha256"]
                or row["candidate_sha256"] != candidate["candidate_sha256"] or digest(path / Path(key).name) != row["candidate_sha256"]):
            raise ValueError(f"literal archive differs from its cold compiler receipt for {key}")
        order = row["ffi_order"]
        bounded = "followup_cmsg_sha256" in ledger["inputs"]
        if bounded:
            from bounded_cmsg_next import HELPER
            if len(order) < 2 or order[-1] != BOUNDED_CMSG or ledger["inputs"]["followup_cmsg_sha256"] != digest(HELPER):
                raise ValueError(f"unexpected ancillary-message follow-up in {key}")
            order = order[:-1]
        followup = "followup_leaf_syntax_sha256" in ledger["inputs"]
        if followup and (len(order) < 2 or order[-1] != LEAF_LAYOUTS or
                         ledger["inputs"]["followup_leaf_syntax_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/leaf-layouts.rs")):
            raise ValueError(f"unexpected leaf layout follow-up in {key}")
        ranked_pass = order[-2] if followup else order[-1]
        if ranked_pass not in allowed:
            raise ValueError(f"final source transformation differs from the batch for {key}")
        passes = row["ffi_passes"]
        old = selected.get(key, {}).get("pilot")
        gain = row["raw_pointer_types_removed"] - (old["raw_pointer_types_removed"] if old else 0)
        if gain <= 0:
            continue
        # An overlapping declaration batch may have qualified while this archive compiled.
        # Accept it only if its complete compiler input is one of this build's source states.
        if old != parent and (old is None or old["candidate_sources_sha256"] not in {passes[n]["after"] for n in order}):
            continue
        if row["candidate_sha256"] != row["control_sha256"] and not namespace_available(key, row):
            continue
        selected[key] = dict(directory=candidate["directory"], pilot=row)
        facts = passes[ranked_pass]["facts"]
        if ranked_pass == LEAF_LAYOUTS:
            details = dict(shared_leaf_layouts=len(facts["leaf_layouts"]),
                           reexported_definitions=sum(len(v["consumers"]) for v in facts["leaf_layouts"].values()))
        elif stdio:
            details = dict(shared_FILE_definitions=len(facts["reexporting_modules"]))
        else:
            details = dict(literal_conversions=facts["c_string_literals"])
        if followup:
            layouts = passes[LEAF_LAYOUTS]["facts"]
            details.update(shared_leaf_layouts=len(layouts["leaf_layouts"]),
                           leaf_pointer_fields_removed=layouts["raw_pointer_types_removed"])
        if bounded:
            iterator = passes[BOUNDED_CMSG]["facts"]
            details.update(bounded_cmsg_modules=len(iterator["modules"]), cmsg_pointer_types_removed=iterator["raw_pointer_types_removed"])
        replaced[key] = dict(gain=gain, **details, candidate_sha256=row["candidate_sha256"], pilot_sha256=candidate["pilot_sha256"])
    return save_recount(control, previous, output, base, selected, replaced, {input_key: ledger["inputs"]})


def save_recount(control, previous, output, base, selected, replaced, provenance):
    """Replay all 499 names and serialize an exact selection delta for enrolled cold archives."""
    if not replaced:
        return None
    changed, identical = [], []
    for item in selected.values():
        r = item["pilot"]
        (identical if r["candidate_sha256"] == r["control_sha256"] else changed).append(ROOT / item["directory"])
    measured = plan(control, changed, extra_foreign=identical)
    if measured["archives"] != selected or base["counts"]["all"]["after"] - measured["counts"]["all"]["after"] != sum(r["gain"] for r in replaced.values()):
        raise ValueError("complete compiler census differs from the selected cold builds")
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "selection"
        stage.mkdir()
        manifest = stage / "selection.json"
        write_result(manifest, measured)
        write_result(stage / "delta.json", pack(previous.read_bytes(), manifest.read_bytes()))
        proof = dict(compiler_control_sha256=digest(control), previous_selection_sha256=digest(previous),
                     **provenance, selection_sha256=digest(manifest),
                     selection_delta_sha256=digest(stage / "delta.json"), replacements=replaced, counts=measured["counts"])
        write_result(stage / "source.json", proof)
        stage.rename(output)
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "batch_parent", "results", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    report = select(args.control, args.previous, args.batch_parent, args.results, args.output)
    print(report["counts"]["all"]["after"] if report else "no stronger compatible literal archives")
