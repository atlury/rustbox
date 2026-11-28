#!/usr/bin/env python3
"""Measure socket layout sharing after the verified IPRoute2 reader and unused-layout passes."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from pathlib import Path
from build_checked_errno import replay
from build_iproute2_group_route_tables import substitute
from link_rustbox_multicall import IPROUTE2_PROGRAMS
from qualify_socket_message_archives import checked_layout
from verify_unused_type_rebase import read, digest, write_result


def check(control,selection,previous,output):
    manifest, earlier = read(selection), read(previous)
    if manifest["parent_link_sha256"] != digest(control) or earlier["compiler_selection_sha256"] != digest(selection):
        raise ValueError("expected the preceding IPRoute2 compiler inputs")
    rows = {}
    for key, prior in sorted(earlier["engines"].items()):
        parent = manifest["archives"].get(key,{}).get("pilot")
        if parent and "group_helper_sha256" in parent:
            parent = parent.get("route_declaration_parent")
        def apply(crate,sources):
            return substitute(crate,sources,parent,protodown=True,stdio=True,cmsg=True,closed_sites={},
                              attr_readers=True,unused_layouts=True,socket_layouts=True)
        current=replay(control,key,transform=apply)
        stage=current["route_socket_layouts"]
        if stage["parent_sources_sha256"] != prior["final_sources_sha256"] or current["route_unused_layouts"] != prior["unused_layouts"]:
            raise ValueError(f"socket pass displaced preceding IPRoute2 compiler inputs for {key}")
        rows[key]=dict(stage=stage,oracle=checked_layout(stage),candidate_sources_sha256=current["candidate_sources_sha256"])
    if {Path(k).name[3:-8] for k in rows} != set(IPROUTE2_PROGRAMS):
        raise ValueError("incomplete IPRoute2 engine inventory")
    write_result(output,dict(control_sha256=digest(control),compiler_selection_sha256=digest(selection),
                             previous_stage_sha256=digest(previous),engines=rows,
                             candidate_pointer_types_removed=sum(v["stage"]["raw_pointer_types_removed"] for v in rows.values())))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("control","selection","previous","output"):
        p.add_argument(arg,type=Path)
    a=p.parse_args()
    check(a.control,a.selection,a.previous,a.output)
