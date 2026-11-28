#!/usr/bin/env python3
"""Build the same IPRoute2 archive with owned device-group and routing-table lookups."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path

import build_group_names as groups
import build_iproute2_route_tables as tables
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate

MARKER = ".rustbox-owned-groups-and-tables"
RECIPE = ".rustbox-route-declaration-parent.json"


def transform(original):
    routes, route = tables.transform(original)
    both, group = groups.transform(routes)
    grouped, _ = groups.transform(original)
    reversed_order, _ = tables.transform(grouped)
    if both != reversed_order:
        raise ValueError("the two rt_names rewrites overlap")
    return both, dict(route, group_helper_sha256=group["helper_sha256"],
                                candidate_module_sha256=sha256(both).hexdigest(),
                                raw_pointer_types_removed=route["raw_pointer_types_removed"] + group["raw_pointer_types_removed"])


def substitute(crate, sources, parent=None):
    module, = (name for name in sources if Path(name).name == "rt_names.rs")
    original = (crate / module).read_bytes()
    if parent is None:
        both, facts = transform(original)
        return {module: both}, dict(facts, module=module)
    from check_e2fsprogs_dirhash_arrays import source_list_digest
    from prune_private_inlines import POINTER
    from qualify_unused_type_batch import replay_selected_modules
    changes = replay_selected_modules(sources, lambda n: (crate/n).read_bytes(), parent)
    selected = {**sources, **{k: sha256(data).hexdigest() for k, data in changes.items()}}
    if source_list_digest(selected) != parent["candidate_sources_sha256"]:
        raise ValueError("route tables require the exact selected declaration sources")
    both, facts = transform(changes.get(module, original))
    changes[module] = both
    total = sum(len(POINTER.findall((crate/n).read_bytes())) - len(POINTER.findall(data)) for n, data in changes.items())
    if total != parent["raw_pointer_types_removed"] + facts["raw_pointer_types_removed"]:
        raise ValueError("owned tables and declaration changes have different pointer totals")
    return changes, dict(facts, module=module, route_declaration_parent=parent, raw_pointer_types_removed=total)


def read_recipe(folder):
    recipe = folder / RECIPE
    return json.loads(recipe.read_bytes()) if recipe.exists() else None


def build(link, archive, output, parent=None):
    release = json.loads(link.read_bytes())
    if parent and (parent["archive"] != archive or parent["control_sha256"] != release["source_library_sha256"][archive]):
        raise ValueError("declaration parent belongs to another compiler archive")
    def prepare(folder):
        if parent:
            with (folder / RECIPE).open("x") as f:
                json.dump(parent, f)
    origin = cargo_origin(release, archive)
    if direct_crate(origin) is None:
        stage_selected_archive(link, output, archive, MARKER, Path(__file__).name, prepare_crate=prepare, linux_scratch=True)
    else:
        from build_group_names_bridge import check_bridge
        from direct_source_pair import build_pair
        check_bridge(link, archive)
        build_pair(link, output, archive, Path(__file__).name, ["--direct", archive],
                   lambda crate, files: substitute(crate, files, parent), prepare_stage=prepare)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link", type=Path)
    parser.add_argument("--archive")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--mounted", type=Path)
    parser.add_argument("--direct")
    args = parser.parse_args()
    if args.mounted:
        compile_mounted_sources(args.mounted, lambda crate, files: substitute(crate, files, read_recipe(crate)),
                                MARKER, allow_identical=False)
    elif args.direct:
        from build_group_names_bridge import check_bridge
        from direct_source_pair import mounted_pair
        link = Path("/trial/release.json")
        check_bridge(link, args.direct)
        mounted_pair(link, Path("/trial/result"), args.direct, lambda crate, files: substitute(crate, files, read_recipe(Path("/trial"))),
                     allow_identical=False)
    elif args.link and args.archive and args.output:
        build(args.link, args.archive, args.output)
    else:
        parser.error("supply --link, --archive and --output")
