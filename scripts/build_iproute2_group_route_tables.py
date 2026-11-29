#!/usr/bin/env python3
"""Build the same IPRoute2 archive with owned device-group and routing-table lookups."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_group_names as groups
import build_iproute2_route_tables as tables
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT
from prune_private_inlines import POINTER

MARKER = ".rustbox-owned-groups-and-tables"
RECIPE = ".rustbox-route-declaration-parent.json"
PROTODOWN = ".rustbox-protodown-reasons"
STDIO = ".rustbox-route-shared-stdio"
CMSG = ".rustbox-route-bounded-cmsg"
PRIVATE_EXPORTS = ".rustbox-route-private-exports"
SOCKET = ".rustbox-route-socket-layouts"
UNUSED_LAYOUTS = ".rustbox-route-unused-layouts"
ATTR_READERS = ".rustbox-route-attr-readers"
CLOSED = ".rustbox-route-closed-helpers"
PREFIX_MATCH = ".rustbox-route-prefix-match"
FOREIGN = ".rustbox-route-foreign-declarations"


def add_protodown(source):
    helper = ROOT / "compat/iproute2/protodown_reasons.rs"
    start = source.index(b"static mut protodown_reason_tab:")
    last = source.index(b'pub unsafe extern "C" fn protodown_reason_a2n(', start)
    stop = source.index(b"\n}\n", last) + 3
    if sha256(source[start:stop]).hexdigest() != "0adfb0350cf45a98022a9628c0321f993c8372a04efd1f0e7f1767713027cbdf":
        raise ValueError("unrecognized generated protodown definitions")
    new = helper.read_bytes()
    removed = len(POINTER.findall(source[start:stop])) - len(POINTER.findall(new))
    if removed != 8:
        raise ValueError("unexpected protodown pointer recount")
    return source[:start] + new + source[stop:], dict(protodown_helper_sha256=sha256(new).hexdigest(),
                                                       protodown_pointer_types_removed=removed)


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


def apply_layer(crate, sources, changes, transform):
    from check_e2fsprogs_dirhash_arrays import source_list_digest
    hashes = sources.copy()
    with TemporaryDirectory() as tmp:
        view = Path(tmp)
        for name in sources:
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("invalid compiler-selected module")
            target = view / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if name in changes:
                target.write_bytes(changes[name])
                hashes[name] = sha256(changes[name]).hexdigest()
            else:
                target.symlink_to((crate / name).resolve())
        edits, facts = transform(view, hashes)
    return edits, dict(facts, parent_sources_sha256=source_list_digest(hashes))


def substitute(crate, sources, parent=None, *, protodown=False, stdio=False, cmsg=False,
               diagnose=None, closed_sites=None, attr_readers=False, unused_layouts=False, socket_layouts=False, private_engine=None, foreign_diagnose=None, prefix_match=False):
    module, = (name for name in sources if Path(name).name == "rt_names.rs")
    original = (crate / module).read_bytes()
    from check_e2fsprogs_dirhash_arrays import source_list_digest
    from qualify_unused_type_batch import replay_selected_modules
    changes = {}
    if parent is not None:
        changes = replay_selected_modules(sources, lambda n: (crate/n).read_bytes(), parent)
        selected = {**sources, **{k: sha256(data).hexdigest() for k, data in changes.items()}}
        if source_list_digest(selected) != parent["candidate_sources_sha256"]:
            raise ValueError("route tables require the exact selected declaration sources")
    both, facts = transform(changes.get(module, original))
    if protodown:
        both, extra = add_protodown(both)
        facts.update(extra, candidate_module_sha256=sha256(both).hexdigest())
        facts["raw_pointer_types_removed"] += extra["protodown_pointer_types_removed"]
    changes[module] = both
    if stdio:
        from build_shared_stdio_pilot import substitute as layouts
        edits, layout = apply_layer(crate, sources, changes, layouts)
        changes.update(edits)
        facts.update(route_stdio=layout, candidate_module_sha256=sha256(changes[module]).hexdigest())
        facts["raw_pointer_types_removed"] += layout["raw_pointer_types_removed"]
    if cmsg:
        from bounded_cmsg_next import substitute as bounded
        edits, iterator = apply_layer(crate, sources, changes, bounded)
        if not iterator["modules"]:
            raise ValueError("no recognized glibc iterator in the selected engine")
        changes.update(edits)
        facts.update(route_cmsg=iterator, candidate_module_sha256=sha256(changes[module]).hexdigest())
        facts["raw_pointer_types_removed"] += iterator["raw_pointer_types_removed"]
    total = sum(len(POINTER.findall((crate/n).read_bytes())) - len(POINTER.findall(data)) for n, data in changes.items())
    if total != (parent or {}).get("raw_pointer_types_removed", 0) + facts["raw_pointer_types_removed"]:
        raise ValueError("owned tables and declaration changes have different pointer totals")
    if diagnose is not None or closed_sites is not None:
        from build_selected_closed_inlines import remove_on_edits
        changes, stage = remove_on_edits(crate, sources, changes, total, diagnose, probe_hidden=True,
                                         recorded_sites=closed_sites, allow_empty=True)
        total = stage.pop("raw_pointer_types_removed")
        facts.update(route_closed_inlines=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if attr_readers:
        from iproute2_attr_readers import substitute as readers
        edits, stage = apply_layer(crate, sources, changes, readers)
        changes.update(edits)
        total += stage["raw_pointer_types_removed"]
        facts.update(route_attr_readers=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if unused_layouts:
        from build_unused_c_types import substitute as layouts
        edits, stage = apply_layer(crate, sources, changes, layouts)
        changes.update(edits)
        total += stage["raw_pointer_types_removed"]
        facts.update(route_unused_layouts=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if socket_layouts:
        from share_socket_message_layouts import substitute as messages
        edits, stage = apply_layer(crate, sources, changes, messages)
        changes.update(edits)
        total += stage["raw_pointer_types_removed"]
        facts.update(route_socket_layouts=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if private_engine:
        from iproute2_private_exports import substitute as private_exports
        edits, stage = apply_layer(crate, sources, changes, lambda c,s: private_exports(c,s,private_engine))
        changes.update(edits)
        total += stage["raw_pointer_types_removed"]
        facts.update(route_private_exports=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if attr_readers or unused_layouts or socket_layouts or private_engine:
        observed = sum(len(POINTER.findall((crate / n).read_bytes())) - len(POINTER.findall(data))
                       for n, data in changes.items())
        if total != observed:
            raise ValueError("final routing transformations differ from the full engine source recount")
    if foreign_diagnose is not None:
        from build_selected_foreign_declarations import remove_on_edits
        changes, stage = remove_on_edits(crate, sources, changes, total, foreign_diagnose)
        total = stage.pop("raw_pointer_types_removed")
        facts.update(route_foreign_declarations=stage, candidate_module_sha256=sha256(changes[module]).hexdigest())
    if prefix_match:
        from iproute2_prefix_match import substitute as match_prefix
        edits, stage = apply_layer(crate, sources, changes, match_prefix)
        if len(edits) != 1:
            raise ValueError("expected one compiled IPRoute2 prefix matcher")
        changes.update(edits)
        total += stage["raw_pointer_types_removed"]
        facts["route_prefix_match"] = stage
    if parent is not None:
        facts["route_declaration_parent"] = parent
    return changes, dict(facts, module=module, raw_pointer_types_removed=total)


def closed_sites_from(row):
    stage = row.get("route_closed_inlines")
    return stage["selected_closed_inlines"]["dead_sites"] if stage is not None else None


def foreign_replay(row):
    if "route_foreign_declarations" in row:
        from build_current_foreign_declarations import apply_spans
        ranges = row["route_foreign_declarations"]["selected_foreign_declarations"]["ranges"]
        return lambda crate, files: apply_spans(crate, files, ranges)
    return None


def checked_foreign(stage):
    from build_current_foreign_declarations import SCANNER, SELECTOR
    from check_cargo_private_inlines import digest
    facts = stage["selected_foreign_declarations"]
    if (facts["scanner_source_sha256"] != digest(SCANNER) or facts["scanner_binary_sha256"] != digest(SELECTOR)
            or facts["declarations_removed"] != sum(map(len, facts["ranges"].values()))
            or facts["raw_pointer_types_removed"] <= 0):
        raise ValueError("invalid IPRoute2 private declaration diagnostics")
    return dict(report_sha256=sha256(json.dumps(stage, sort_keys=True).encode()).hexdigest())


def read_recipe(folder):
    recipe = folder / RECIPE
    return json.loads(recipe.read_bytes()) if recipe.exists() else None


def build(link, archive, output, parent=None, *, protodown=False, stdio=False, cmsg=False, closed=False, attr_readers=False, unused_layouts=False, socket_layouts=False, private_exports=False, foreign=False, prefix_match=False, diagnostic_parent=None):
    release = json.loads(link.read_bytes())
    if parent and (parent["archive"] != archive or parent["control_sha256"] != release["source_library_sha256"][archive]):
        raise ValueError("declaration parent belongs to another compiler archive")
    private_engine = None
    if private_exports:
        from iproute2_private_exports import checked_engine
        private_engine = checked_engine(link,archive,parent)
    def prepare(folder):
        if prefix_match:
            with (folder / PREFIX_MATCH).open("x") as stream:
                if diagnostic_parent is not None:
                    if (diagnostic_parent["archive"] != archive or diagnostic_parent["control_sha256"] != release["source_library_sha256"][archive]
                            or diagnostic_parent.get("route_declaration_parent") != parent):
                        raise ValueError("routing diagnostics belong to another archive or source parent")
                    json.dump(diagnostic_parent, stream)
        if foreign:
            (folder / FOREIGN).touch(exist_ok=False)
        if private_engine:
            (folder/PRIVATE_EXPORTS).write_text(private_engine)
        if socket_layouts:
            (folder / SOCKET).touch(exist_ok=False)
        if unused_layouts:
            (folder / UNUSED_LAYOUTS).touch(exist_ok=False)
        if attr_readers:
            (folder / ATTR_READERS).touch(exist_ok=False)
        if closed:
            (folder / CLOSED).touch(exist_ok=False)
        if protodown:
            (folder / PROTODOWN).touch(exist_ok=False)
        if stdio:
            (folder / STDIO).touch(exist_ok=False)
        if cmsg:
            (folder / CMSG).touch(exist_ok=False)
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
        def replay_from_row(row):
            sites = closed_sites_from(row) if closed else None
            return lambda c, s: substitute(c, s, parent, protodown=protodown, stdio=stdio, cmsg=cmsg, closed_sites=sites,
                                           attr_readers=attr_readers, unused_layouts=unused_layouts, socket_layouts=socket_layouts, private_engine=private_engine,
                                           foreign_diagnose=foreign_replay(row), prefix_match=prefix_match)
        build_pair(link, output, archive, Path(__file__).name, ["--direct", archive], None,
                   replay_from_receipt=replay_from_row, prepare_stage=prepare)


def from_recipe(crate, files, recipe_dir, diagnose=None, foreign_diagnose=None):
    marker = recipe_dir / PREFIX_MATCH
    prior = json.loads(marker.read_bytes()) if marker.is_file() and marker.stat().st_size else None
    closed_sites = None
    if prior is not None:
        closed_sites = closed_sites_from(prior)
        diagnose = None
        foreign_diagnose = foreign_replay(prior)
    changes, facts = substitute(crate, files, read_recipe(recipe_dir), prefix_match=marker.is_file(), closed_sites=closed_sites,
                      foreign_diagnose=foreign_diagnose, protodown=(recipe_dir / PROTODOWN).is_file(),
                      stdio=(recipe_dir / STDIO).is_file(), cmsg=(recipe_dir / CMSG).is_file(), diagnose=diagnose,
                      attr_readers=(recipe_dir / ATTR_READERS).is_file(), unused_layouts=(recipe_dir / UNUSED_LAYOUTS).is_file(),
                      socket_layouts=(recipe_dir / SOCKET).is_file(),
                      private_engine=(recipe_dir/PRIVATE_EXPORTS).read_text() if (recipe_dir/PRIVATE_EXPORTS).is_file() else None)
    if prior is not None:
        for name in ("route_closed_inlines", "route_foreign_declarations"):
            if facts.get(name) != prior.get(name):
                raise ValueError("replayed routing diagnostics differ from their cold receipt")
        if facts["route_prefix_match"]["parent_sources_sha256"] != prior["candidate_sources_sha256"]:
            raise ValueError("prefix replacement would consume different compiler sources")
    return changes, facts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link", type=Path)
    parser.add_argument("--archive")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--mounted", type=Path)
    parser.add_argument("--direct")
    parser.add_argument("--protodown", action="store_true", help="also replace the 32-slot protodown table and its lookup cache")
    parser.add_argument("--shared-stdio", action="store_true", help="also share identical FILE layouts on the final engine sources")
    parser.add_argument("--post-unused-c-types", action="store_true", help="rescan the final routing source for unreachable C layouts")
    parser.add_argument("--discard-private-exports", action="store_true")
    parser.add_argument("--shared-socket-layouts", action="store_true")
    parser.add_argument("--prefix-match", action="store_true")
    parser.add_argument("--attr-readers", action="store_true", help="also use fixed-width native-endian routing attribute readers")
    parser.add_argument("--foreign-declarations", action="store_true", help="diagnose unused private C imports on the final owned routing source")
    parser.add_argument("--closed-helpers", action="store_true", help="also diagnose private inline helpers on the final owned engine sources")
    parser.add_argument("--bounded-cmsg", action="store_true", help="also replace the exact glibc ancillary-message iterator")
    parser.add_argument("--selection", type=Path, help="compiler selection containing the engine's declaration parent")
    args = parser.parse_args()
    if args.mounted:
        from build_closed_inlines import compiler_sites
        from check_cargo_private_inlines import layout
        src, target = layout(args.mounted)
        hidden = (ROOT / src / CLOSED).exists()
        collector = (lambda c, s: compiler_sites(c, s, ROOT / target, metadata_only=True)) if hidden else None
        from build_current_foreign_declarations import substitute as diagnose_foreign
        foreign = (ROOT / src / FOREIGN).exists()
        last = (lambda c, s: diagnose_foreign(c, s, ROOT / target)) if foreign else None
        compile_mounted_sources(args.mounted, lambda c, s: from_recipe(c, s, c, collector, last),
                                MARKER, allow_identical=False, diagnose_first=hidden or foreign)
    elif args.direct:
        from build_group_names_bridge import check_bridge
        from direct_source_pair import mounted_pair
        link = Path("/trial/release.json")
        check_bridge(link, args.direct)
        from build_closed_inlines import direct_sites
        folder = Path("/trial")
        hidden = (folder / CLOSED).exists()
        foreign = (folder / FOREIGN).exists()
        def apply(crate, sources, compiler):
            with TemporaryDirectory() as tmp:
                collector = (lambda c, s: direct_sites(c, s, compiler, Path(tmp))) if hidden else None
                from build_current_foreign_declarations import direct_substitute
                last = (lambda c, s: direct_substitute(c, s, compiler)) if foreign else None
                return from_recipe(crate, sources, folder, collector, last)
        mounted_pair(link, folder / "result", args.direct, apply, allow_identical=False,
                     use_compiler=True, diagnose_first=hidden or foreign)
    elif args.link and args.archive and args.output:
        parent = None
        if args.selection:
            selection = json.loads(args.selection.read_bytes())
            if selection["parent_link_sha256"] != sha256(args.link.read_bytes()).hexdigest():
                parser.error("selection belongs to another compiler control")
            parent = selection["archives"].get(args.archive, {}).get("pilot")
            if parent and "group_helper_sha256" in parent:
                parent = parent.get("route_declaration_parent")
        build(args.link, args.archive, args.output, parent, protodown=args.protodown, stdio=args.shared_stdio, cmsg=args.bounded_cmsg, closed=args.closed_helpers, attr_readers=args.attr_readers, unused_layouts=args.post_unused_c_types, socket_layouts=args.shared_socket_layouts, private_exports=args.discard_private_exports, foreign=args.foreign_declarations, prefix_match=args.prefix_match)
    else:
        parser.error("supply --link, --archive and --output")
