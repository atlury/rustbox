#!/usr/bin/env python3
"""Check the prefix-only route recipe against complete, already-compiled source selections."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_iproute2_group_route_tables as routes
from build_checked_errno import replay
from check_cargo_private_inlines import ROOT, digest
from direct_source_pair import direct_receipt
from iproute2_prefix_match import rewrite
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import census_scanners


def compare(control, selection, ranking):
    base = json.loads(selection.read_bytes())
    ranked = json.loads(ranking.read_bytes())
    if ranked["selection_sha256"] != digest(selection) or base["parent_link_sha256"] != digest(control):
        raise ValueError("selection or archive ranking changed")
    results = {}
    markers = {routes.PROTODOWN: "protodown_helper_sha256", routes.STDIO: "route_stdio",
               routes.CMSG: "route_cmsg", routes.CLOSED: "route_closed_inlines", routes.FOREIGN: "route_foreign_declarations",
               routes.ATTR_READERS: "route_attr_readers", routes.UNUSED_LAYOUTS: "route_unused_layouts",
               routes.SOCKET: "route_socket_layouts"}

    def unexpected(*_):
        raise AssertionError("an existing compiler diagnostic was requested again")

    for key, target in ranked["archives"].items():
        entry = base["archives"].get(key)
        if not entry:
            continue
        prior = entry["pilot"]
        if not any(field in prior for field in ("route_closed_inlines", "route_foreign_declarations")):
            continue
        archive = ROOT / entry["directory"] / Path(key).name
        if digest(archive) != prior["candidate_sha256"] or prior != json.loads(archive.with_name("pilot.json").read_bytes()):
            raise ValueError("cold routing receipt changed")
        with TemporaryDirectory() as tmp:
            recipe = Path(tmp)
            for marker, field in markers.items():
                if field in prior:
                    (recipe / marker).touch()
            if "route_private_exports" in prior:
                (recipe / routes.PRIVATE_EXPORTS).write_text(prior["route_private_exports"]["engine"])
            (recipe / routes.PREFIX_MATCH).write_text(json.dumps(prior))
            if "route_declaration_parent" in prior:
                (recipe / routes.RECIPE).write_text(json.dumps(prior["route_declaration_parent"]))

            def check(crate, sources):
                before = replay_selected_modules(sources, lambda n: (crate / n).read_bytes(), prior)
                name = target["module"]
                data = before[name] if name in before else (crate / name).read_bytes()
                assert sha256(data).hexdigest() == target["source_sha256"]
                after = rewrite(data)
                assert after is not None
                expected = dict(before)
                expected[name] = after
                changes, facts = routes.from_recipe(crate, sources, recipe, unexpected, unexpected)
                assert changes == expected
                if not results:
                    stale = dict(prior, candidate_sources_sha256="0" * 64)
                    (recipe / routes.PREFIX_MATCH).write_text(json.dumps(stale))
                    try:
                        routes.from_recipe(crate, sources, recipe, unexpected, unexpected)
                    except ValueError as error:
                        assert str(error) == "prefix replacement would consume different compiler sources"
                    else:
                        raise AssertionError("stale compiler input was accepted")
                    finally:
                        (recipe / routes.PREFIX_MATCH).write_text(json.dumps(prior))
                assert facts["route_prefix_match"]["parent_sources_sha256"] == prior["candidate_sources_sha256"]
                assert facts["raw_pointer_types_removed"] == prior["raw_pointer_types_removed"] + target["gain"]
                return changes, facts

            row = direct_receipt(control, key, check) if "rustc_archive" in prior else replay(control, key, transform=check)
            results[key] = dict(prior_source_sha256=prior["candidate_sources_sha256"],
                                final_source_sha256=row["candidate_sources_sha256"], gain=target["gain"])
    if not results:
        raise ValueError("no compatible routing diagnostics in this selection")
    return dict(selection_sha256=digest(selection), control_sha256=digest(control), engines=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "ranking"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    with census_scanners():
        print(json.dumps(compare(args.control, args.selection, args.ranking), sort_keys=True, indent=2))
