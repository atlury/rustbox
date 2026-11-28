#!/usr/bin/env python3
"""Verify the private-helper diagnostic view on the previously replayed IPRoute2 sources."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from pathlib import Path

from build_checked_errno import replay
from build_iproute2_group_route_tables import substitute
from link_rustbox_multicall import IPROUTE2_PROGRAMS
from verify_unused_type_rebase import digest, read, write_result


def check(link, selection, reference, output, *, attr_readers=False, reader_reference=None):
    prior = read(reference)
    basis = read(selection)
    if (basis["parent_link_sha256"] != digest(link) or prior["compiler_selection_sha256"] != digest(selection)
            or len(prior["engines"]) != len(IPROUTE2_PROGRAMS)):
        raise ValueError("expected the complete prior composed source selection")
    checked_readers = read(reader_reference) if reader_reference else None
    if checked_readers and (not attr_readers or checked_readers["compiler_selection_sha256"] != digest(selection)
                            or checked_readers["reference_sha256"] != digest(reference)):
        raise ValueError("post-layout comparison requires the same preceding reader composition")
    rows = {}
    for key, known in prior["engines"].items():
        parent = basis["archives"].get(key, {}).get("pilot")
        if parent and "group_helper_sha256" in parent:
            parent = parent.get("route_declaration_parent")
        def apply(c, s):
            # No compiler has nominated any site during this source-only check.
            return substitute(c, s, parent, protodown=True, stdio=True, cmsg=True, closed_sites={}, attr_readers=attr_readers, unused_layouts=bool(checked_readers))
        actual = replay(link, key, transform=apply)
        stage = actual["route_closed_inlines"]
        reader_stage = actual.get("route_attr_readers")
        before_readers = reader_stage["parent_sources_sha256"] if reader_stage else actual["candidate_sources_sha256"]
        if (stage["selected_closed_inlines"]["raw_pointer_types_removed"] != 0
                or actual["route_stdio"]["raw_pointer_types_removed"] != known["field_pointer_types"]
                or actual["route_cmsg"]["raw_pointer_types_removed"] != known["cmsg_pointer_types"]
                or actual["protodown_pointer_types_removed"] != known["protodown_pointer_types"]
                or stage["diagnostic_sources_sha256"] != before_readers
                or before_readers != known["candidate_sources_sha256"]):
            raise ValueError(f"diagnostic overlay changed the composed production source for {key}")
        rows[key] = dict(production_sources_sha256=stage["diagnostic_sources_sha256"], **stage["hidden_inline_diagnostics"])
        if attr_readers:
            from iproute2_attr_readers import checked_oracle
            after_readers = actual["route_unused_layouts"]["parent_sources_sha256"] if checked_readers else actual["candidate_sources_sha256"]
            rows[key].update(reader_final_sources_sha256=after_readers,
                             readers=reader_stage, oracle=checked_oracle(reader_stage))
        if checked_readers:
            if rows[key] != checked_readers["engines"][key]:
                raise ValueError(f"preceding attribute reader sources changed for {key}")
            rows[key].update(unused_layouts=actual["route_unused_layouts"], final_sources_sha256=actual["candidate_sources_sha256"])
    result = dict(compiler_selection_sha256=digest(selection), reference_sha256=digest(reference),
                 diagnostic_candidates=sum(r["candidate_identifiers"] for r in rows.values()), engines=rows)
    if attr_readers:
        result["reader_pointer_types"] = sum(r["readers"]["raw_pointer_types_removed"] for r in rows.values())
    if checked_readers:
        result.update(reader_evidence_sha256=digest(reader_reference),
                      unused_pointer_types=sum(r["unused_layouts"]["raw_pointer_types_removed"] for r in rows.values()))
    write_result(output, result)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("link", "selection", "reference", "output"):
        cli.add_argument(field, type=Path)
    cli.add_argument("--attr-readers", action="store_true")
    cli.add_argument("--after-readers", type=Path, help="verify the preceding reader source receipt and rescan for unused C types")
    args = cli.parse_args()
    check(args.link, args.selection, args.reference, args.output, attr_readers=args.attr_readers, reader_reference=args.after_readers)
