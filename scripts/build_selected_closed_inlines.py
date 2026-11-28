#!/usr/bin/env python3
"""Remove compiler-dead private inline groups from an exact previously selected archive."""
# SPDX-License-Identifier: 0BSD
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_closed_inlines import SCANNER, compiler_sites, direct_sites, substitution
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest, layout
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import syntax_tool

RECIPE = ".rustbox-closed-inline-selection.json"
MARKER = ".rustbox-selected-closed-inlines"


def transform(crate, sources, parent, diagnose):
    # The compiler must see exactly the same crate and paths as the selected archive.
    # The surrounding cold builder needs the original files back before applying edits.
    if parent and "group_helper_sha256" in parent:
        raise ValueError("owned routing tables require per-engine qualification")
    edits = replay_selected_modules(sources, lambda n: (crate / n).read_bytes(), parent) if parent else {}
    selected = sources.copy()
    with ExitStack() as restore:
        for module, data in edits.items():
            path = crate / module
            original = path.read_bytes()
            if sha256(original).hexdigest() != sources[module]:
                raise ValueError(f"unexpected source before staging {module}")
            restore.callback(path.write_bytes, original)
            path.write_bytes(data)
            selected[module] = sha256(data).hexdigest()
        selected_sha = source_list_digest(selected)
        if parent and selected_sha != parent["candidate_sources_sha256"]:
            raise ValueError("diagnostic compiler sources differ from the selected archive")
        sites = diagnose(crate, selected)
        removed, facts = substitution(crate, selected, sites, syntax_tool(SCANNER))
    edits = {**edits, **removed}
    total = sum(len(POINTER.findall((crate / name).read_bytes())) - len(POINTER.findall(data))
                for name, data in edits.items())
    if total != (parent or {}).get("raw_pointer_types_removed", 0) + facts["raw_pointer_types_removed"]:
        raise ValueError("original-to-final recount differs from the compiler-dead group removal")
    result = dict(closed_inline_parent=parent, selected_closed_inlines=facts,
                  diagnostic_sources_sha256=selected_sha, raw_pointer_types_removed=total)
    for field in ("bounded_cmp", "bounded_parser"):
        if field in (parent or {}):
            result[field] = parent[field]
    return edits, result


def recorded(row):
    sites = row["selected_closed_inlines"]["dead_sites"]
    def apply(crate, sources):
        return transform(crate, sources, row["closed_inline_parent"], lambda c, s: sites)
    return apply


def build(link, key, parent, output):
    release = json.loads(link.read_bytes())
    if parent and (parent["archive"] != key or parent["control_sha256"] != release["source_library_sha256"][key]):
        raise ValueError("private helper parent belongs to a different archive")
    def prepare(crate):
        with (crate / RECIPE).open("x") as out:
            json.dump(parent, out)
    if direct_crate(cargo_origin(release, key)) is not None:
        build_pair(link, output, key, Path(__file__).name, ["--direct", key], None,
                   replay_from_receipt=recorded, prepare_stage=prepare)
    else:
        if output.exists():
            raise FileExistsError(output)
        with TemporaryDirectory(dir=output.parent) as tmp:
            stage = Path(tmp) / "archive"
            stage_selected_archive(link, stage, key, MARKER, Path(__file__).name, prepare, linux_scratch=True)
            replay(link, key, stage, transform=recorded(json.loads((stage / "pilot.json").read_bytes())))
            stage.rename(output)
    row = json.loads((output / "pilot.json").read_bytes())
    if row["closed_inline_parent"] != parent:
        raise ValueError("cold private helper parent differs from the requested selection")
    return row


def verify(link, key, parent, folder):
    row = json.loads((folder / "pilot.json").read_bytes())
    if row["closed_inline_parent"] != parent:
        raise ValueError("recorded diagnostics belong to another selected archive")
    origin = cargo_origin(json.loads(link.read_bytes()), key)
    if direct_crate(origin) is None:
        replay(link, key, folder, transform=recorded(row))
    else:
        proof = direct_receipt(link, key, recorded(row))
        if row != {**proof, "candidate_sha256": digest(folder / Path(key).name)}:
            raise ValueError("replayed direct archive differs from the cold compiler receipt")
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("link", "selection", "output", "mounted"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--archive")
    parser.add_argument("--direct")
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    if args.mounted:
        crate, target = layout(args.mounted)
        parent = json.loads((ROOT / crate / RECIPE).read_bytes())
        def apply(c, s):
            return transform(c, s, parent, lambda crate, selected: compiler_sites(crate, selected, ROOT / target))
        compile_mounted_sources(args.mounted, apply, MARKER, allow_identical=True)
    elif args.direct:
        parent = json.loads((Path("/trial") / RECIPE).read_bytes())
        def apply(c, s, compiler):
            with TemporaryDirectory() as tmp:
                return transform(c, s, parent, lambda crate, selected: direct_sites(crate, selected, compiler, Path(tmp)))
        mounted_pair(Path("/trial/release.json"), Path("/trial/result"), args.direct, apply,
                     allow_identical=True, use_compiler=True)
    elif args.link and args.selection and args.archive and args.output:
        manifest = json.loads(args.selection.read_bytes())
        if manifest["parent_link_sha256"] != digest(args.link):
            parser.error("selection belongs to a different release")
        parent = manifest["archives"].get(args.archive, {}).get("pilot")
        operation = verify if args.replay else build
        row = operation(args.link, args.archive, parent, args.output)
        print(f"Removed {row['selected_closed_inlines']['raw_pointer_types_removed']} additional raw pointer types.")
    else:
        parser.error("supply the release, compiler selection, archive and output")
