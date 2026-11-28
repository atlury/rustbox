#!/usr/bin/env python3
"""Verify the private-helper diagnostic view on the previously replayed IPRoute2 sources."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from pathlib import Path

from build_checked_errno import replay
from build_iproute2_group_route_tables import substitute
from link_rustbox_multicall import IPROUTE2_PROGRAMS
from verify_unused_type_rebase import digest, read, write_result


def check(link, selection, reference, output):
    prior = read(reference)
    basis = read(selection)
    if (basis["parent_link_sha256"] != digest(link) or prior["compiler_selection_sha256"] != digest(selection)
            or len(prior["engines"]) != len(IPROUTE2_PROGRAMS)):
        raise ValueError("expected the complete prior composed source selection")
    rows = {}
    for key, known in prior["engines"].items():
        parent = basis["archives"].get(key, {}).get("pilot")
        if parent and "group_helper_sha256" in parent:
            parent = parent.get("route_declaration_parent")
        def apply(c, s):
            # No compiler has nominated any site during this source-only check.
            return substitute(c, s, parent, protodown=True, stdio=True, cmsg=True, closed_sites={})
        actual = replay(link, key, transform=apply)
        stage = actual["route_closed_inlines"]
        if (stage["selected_closed_inlines"]["raw_pointer_types_removed"] != 0
                or actual["route_stdio"]["raw_pointer_types_removed"] != known["field_pointer_types"]
                or actual["route_cmsg"]["raw_pointer_types_removed"] != known["cmsg_pointer_types"]
                or actual["protodown_pointer_types_removed"] != known["protodown_pointer_types"]
                or stage["diagnostic_sources_sha256"] != actual["candidate_sources_sha256"]
                or actual["candidate_sources_sha256"] != known["candidate_sources_sha256"]):
            raise ValueError(f"diagnostic overlay changed the composed production source for {key}")
        rows[key] = dict(production_sources_sha256=stage["diagnostic_sources_sha256"], **stage["hidden_inline_diagnostics"])
    write_result(output, dict(compiler_selection_sha256=digest(selection), reference_sha256=digest(reference),
                 diagnostic_candidates=sum(r["candidate_identifiers"] for r in rows.values()), engines=rows))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("link", "selection", "reference", "output"):
        cli.add_argument(field, type=Path)
    args = cli.parse_args()
    check(args.link, args.selection, args.reference, args.output)
