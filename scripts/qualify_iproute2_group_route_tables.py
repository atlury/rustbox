#!/usr/bin/env python3
"""Compare both owned name tables in one compiled IPRoute2 engine against canonical C."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import fcntl
import json
from pathlib import Path
import subprocess
import sys

from build_checked_errno import replay
from build_iproute2_group_route_tables import build, checked_foreign, closed_sites_from, foreign_replay, substitute
from check_cargo_private_inlines import ROOT, digest
from direct_source_pair import direct_receipt
from link_rustbox_multicall import IPROUTE2_PROGRAMS
from qualify_iproute2_combined_names import write_result
from stage_dsfield_archives import FIELD, candidate_path, parent_view


def qualify(link, engine, directory, parent_selection=None, *, protodown=False, stdio=False, cmsg=False, closed=False, attr_readers=False, unused_layouts=False, socket_layouts=False, private_exports=False, foreign=False, prefix_match=False, reuse_diagnostics=False, prepare_only=False):
    link_hash = digest(link)
    release = json.loads(link.read_bytes())
    parent_view(release)
    key, = (str(path) for row in release[FIELD].values()
            if (path := candidate_path(row)).name == f"lib{engine}_audit.a")
    selection = json.loads(parent_selection.read_bytes()) if parent_selection else None
    if selection is not None and selection["parent_link_sha256"] != link_hash:
        raise ValueError("the selected declarations belong to another source release")
    parent = selection["archives"].get(key, {}).get("pilot") if selection else None
    diagnostic_parent = None
    if reuse_diagnostics and prefix_match and parent and "group_helper_sha256" in parent and (closed or foreign):
        previous = selection["archives"][key]
        folder = ROOT / previous["directory"]
        if (json.loads((folder / "pilot.json").read_bytes()) != parent
                or digest(folder / Path(key).name) != parent["candidate_sha256"]):
            raise ValueError("previous routing diagnostics lack their matching cold archive")
        diagnostic_parent = parent
    if parent and "group_helper_sha256" in parent:
        parent = parent.get("route_declaration_parent")
    directory.mkdir(exist_ok=True)
    trial = directory / engine
    with (directory / (engine + ".lock")).open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if prepare_only else 0))
        except BlockingIOError:
            if prepare_only:
                return None
            raise
        if not trial.exists():
            build(link, key, trial, parent, protodown=protodown, stdio=stdio, cmsg=cmsg, closed=closed, attr_readers=attr_readers, unused_layouts=unused_layouts, socket_layouts=socket_layouts, private_exports=private_exports, foreign=foreign, prefix_match=prefix_match, diagnostic_parent=diagnostic_parent)
        pilot = json.loads((trial / "pilot.json").read_bytes())
        if prefix_match != ("route_prefix_match" in pilot):
            raise ValueError("stored prefix matcher differs from requested mode")
        if foreign != ("route_foreign_declarations" in pilot):
            raise ValueError("stored routing archive has a different private declaration mode")
        if closed != ("route_closed_inlines" in pilot):
            raise ValueError("stored route helper diagnostic mode differs from this qualification")
        private_engine = None
        if "route_private_exports" in pilot:
            from iproute2_private_exports import checked_engine
            private_engine = checked_engine(link,key,parent)
        elif private_exports:
            raise ValueError("archive was built without the requested private export removal")
        sites = closed_sites_from(pilot)
        def apply(crate, modules):
            return substitute(crate, modules, parent, protodown=protodown, stdio=stdio, cmsg=cmsg, closed_sites=sites, attr_readers=attr_readers, unused_layouts=unused_layouts, socket_layouts=socket_layouts, private_engine=private_engine, foreign_diagnose=foreign_replay(pilot), prefix_match=prefix_match)
        facts = (direct_receipt(link, key, apply) if "rustc_archive" in pilot else replay(link, key, transform=apply))
        if dict(facts, candidate_sha256=digest(trial / Path(key).name)) != pilot:
            raise ValueError(f"{engine} differs from its joint compiler source replay")
        if prepare_only:
            return dict(archive=pilot)
        references = (("group", "test_group_names.py", "iproute2-group-names-pilot.json"),
                      ("route", "test_iproute2_route_tables.py", "iproute2-route-tables-standalone.json"))
        checks = {}
        for kind, driver, reference in references:
            baseline = json.loads((ROOT / "evidence" / reference).read_bytes())
            path = directory / f"{engine}-{kind}.json"
            observed = (json.loads(path.read_bytes()) if path.exists() else
                        json.loads(subprocess.check_output([sys.executable, "-B", ROOT / "scripts" / driver,
                                                            "--link", link, "--pilot", trial])))
            helper = pilot["group_helper_sha256" if kind == "group" else "helper_sha256"]
            expected = dict(pilot, helper_sha256=helper)
            if (any(observed[k] != v for k, v in expected.items()) or
                    any(observed[k] != baseline[k] for k in ("driver_sha256", "oracle_compilers", "memcheck_runs",
                                                             "canonical_sha256", "helper_sha256"))):
                raise ValueError(f"{engine} {kind} archive or canonical inputs changed")
            profiles = lambda report: [dict(profile, public_statuses=[]) for profile in report["profiles"]]
            if profiles(observed) != profiles(baseline):
                raise ValueError(f"{engine} {kind} lookup results differ from the canonical reference")
            if not path.exists():
                write_result(path, observed)
            checks[kind] = dict(report_sha256=digest(path), profiles=len(observed["profiles"]),
                                memcheck_runs=observed["memcheck_runs"], canonical_reference=reference)
        if prefix_match:
            from iproute2_prefix_match import checked_oracle
            checks["prefix_match"] = checked_oracle(pilot["route_prefix_match"])
        if protodown:
            from test_iproute2_protodown import REFERENCE, verify_archive
            path = directory / f"{engine}-protodown.json"
            observed = (json.loads(path.read_bytes()) if path.exists() else json.loads(subprocess.check_output(
                [sys.executable, "-B", ROOT / "scripts/test_iproute2_protodown.py", "--archive", trial / Path(key).name])))
            verify_archive(observed, pilot)
            if not path.exists():
                write_result(path, observed)
            checks["protodown"] = dict(report_sha256=digest(path), canonical_reference=REFERENCE)
        if cmsg:
            from bounded_cmsg_next import checked_oracle
            checks["cmsg"] = checked_oracle(pilot["route_cmsg"])
        if socket_layouts:
            from qualify_socket_message_archives import checked_layout
            checks["socket_layouts"] = checked_layout(pilot["route_socket_layouts"])
        if attr_readers:
            from iproute2_attr_readers import checked_oracle
            checks["attr_readers"] = checked_oracle(pilot["route_attr_readers"])
        if foreign:
            checks["foreign_declarations"] = checked_foreign(pilot["route_foreign_declarations"])
        if private_engine:
            from iproute2_private_exports import checked_stage
            checks["private_exports"] = checked_stage(engine,pilot["route_private_exports"])
        if digest(link) != link_hash:
            raise ValueError("link changed while checking the engine")
        result = dict(archive=pilot, link_sha256=link_hash, checks=checks)
        write_result(directory / (engine + ".json"), result)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("engine", choices=IPROUTE2_PROGRAMS)
    parser.add_argument("--parent-selection", type=Path)
    parser.add_argument("--protodown", action="store_true")
    parser.add_argument("--shared-stdio", action="store_true")
    parser.add_argument("--post-unused-c-types", action="store_true")
    parser.add_argument("--discard-private-exports", action="store_true")
    parser.add_argument("--shared-socket-layouts", action="store_true")
    parser.add_argument("--prefix-match", action="store_true")
    parser.add_argument("--attr-readers", action="store_true")
    parser.add_argument("--foreign-declarations", action="store_true")
    parser.add_argument("--closed-helpers", action="store_true")
    parser.add_argument("--bounded-cmsg", action="store_true")
    args = parser.parse_args()
    print(json.dumps(qualify(args.link, args.engine, args.directory, args.parent_selection,
                             protodown=args.protodown, stdio=args.shared_stdio, cmsg=args.bounded_cmsg, closed=args.closed_helpers, attr_readers=args.attr_readers, unused_layouts=args.post_unused_c_types, socket_layouts=args.shared_socket_layouts, private_exports=args.discard_private_exports, foreign=args.foreign_declarations, prefix_match=args.prefix_match), sort_keys=True, indent=2))
