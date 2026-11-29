#!/usr/bin/env python3
"""Ask rustc which private C declarations are dead on the selected compiler sources."""
# SPDX-License-Identifier: 0BSD
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_current_foreign_declarations import apply_spans, direct_substitute, substitute
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest, layout
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import build_pair, mounted_pair
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules

MARKER = ".rustbox-selected-foreign-declarations"
RECIPE = ".rustbox-selected-foreign-parent.json"


def transform(crate, sources, parent, diagnose):
    if parent and "group_helper_sha256" in parent:
        raise ValueError("owned routing inputs require the per-engine route comparison receipts")
    edits = replay_selected_modules(sources, lambda name: (crate / name).read_bytes(), parent) if parent else {}
    selected = sources.copy()
    with ExitStack() as restore:
        for name, data in edits.items():
            path = crate / name
            original = path.read_bytes()
            if sha256(original).hexdigest() != sources[name]:
                raise ValueError(f"unexpected original compiler input {name}")
            restore.callback(path.write_bytes, original)
            path.write_bytes(data)
            selected[name] = sha256(data).hexdigest()
        input_hash = source_list_digest(selected)
        if parent and input_hash != parent["candidate_sources_sha256"]:
            raise ValueError("foreign declaration diagnostics would use different compiler sources")
        removed, facts = diagnose(crate, selected)
    edits.update(removed)
    total = sum(len(POINTER.findall((crate / n).read_bytes())) - len(POINTER.findall(data)) for n, data in edits.items())
    if total != (parent or {}).get("raw_pointer_types_removed", 0) + facts["raw_pointer_types_removed"]:
        raise ValueError("combined foreign declaration recount differs")
    result = dict(selected_foreign_declarations=facts, diagnostic_sources_sha256=input_hash,
                  foreign_declaration_parent=parent, raw_pointer_types_removed=total)
    for field in ("bounded_cmp", "bounded_parser"):
        if field in (parent or {}):
            result[field] = parent[field]
    return edits, result


def recorded(row):
    def apply(crate, sources):
        return transform(crate, sources, row["foreign_declaration_parent"],
                         lambda c, s: apply_spans(c, s, row["selected_foreign_declarations"]["ranges"]))
    return apply


def build(link, key, parent, output):
    release = json.loads(link.read_bytes())
    if parent and (parent["archive"] != key or parent["control_sha256"] != release["source_library_sha256"][key]):
        raise ValueError("foreign declaration parent belongs to another archive")
    def prepare(folder):
        with (folder / RECIPE).open("x") as stream:
            json.dump(parent, stream)
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "archive"
        if direct_crate(cargo_origin(release, key)) is not None:
            build_pair(link, stage, key, Path(__file__).name, ["--direct", key], None,
                       replay_from_receipt=recorded, prepare_stage=prepare)
        else:
            stage_selected_archive(link, stage, key, MARKER, Path(__file__).name, prepare, linux_scratch=True)
            row = json.loads((stage / "pilot.json").read_bytes())
            replay(link, key, stage, transform=recorded(row))
        row = json.loads((stage / "pilot.json").read_bytes())
        if row["foreign_declaration_parent"] != parent:
            raise ValueError("cold diagnostics belong to another compiler parent")
        stage.rename(output)
    return row


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("link", "selection", "output", "mounted"):
        cli.add_argument("--" + name, type=Path)
    cli.add_argument("--archive")
    cli.add_argument("--direct")
    a = cli.parse_args()
    if a.direct:
        folder = Path("/trial")
        parent = json.loads((folder / RECIPE).read_bytes())
        def apply(crate, sources, compiler):
            return transform(crate, sources, parent, lambda c, s: direct_substitute(c, s, compiler))
        mounted_pair(folder / "release.json", folder / "result", a.direct, apply,
                     use_compiler=True, diagnose_first=True, allow_identical=True)
    elif a.mounted:
        crate, target = layout(a.mounted)
        parent = json.loads((ROOT / crate / RECIPE).read_bytes())
        def apply(crate, sources):
            return transform(crate, sources, parent, lambda c, s: substitute(c, s, ROOT / target))
        compile_mounted_sources(a.mounted, apply, MARKER, allow_identical=True, diagnose_first=True)
    elif a.link and a.selection and a.archive and a.output:
        selection = json.loads(a.selection.read_bytes())
        if selection["parent_link_sha256"] != digest(a.link):
            cli.error("compiler selection belongs to a different release")
        row = build(a.link, a.archive, selection["archives"].get(a.archive, {}).get("pilot"), a.output)
        print(row["selected_foreign_declarations"]["raw_pointer_types_removed"])
    else:
        cli.error("supply link, selection, archive and output")
