#!/usr/bin/env python3
"""Ask rustc which private C declarations are dead on the selected compiler sources."""
# SPDX-License-Identifier: 0BSD
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_current_foreign_declarations import apply_spans, direct_substitute, substitute
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest, layout
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules

MARKER = ".rustbox-selected-foreign-declarations"
RECIPE = ".rustbox-selected-foreign-parent.json"


def transform(crate, sources, parent, diagnose):
    if parent and "group_helper_sha256" in parent:
        raise ValueError("owned routing inputs require the per-engine route comparison receipts")
    edits = replay_selected_modules(sources, lambda name: (crate / name).read_bytes(), parent) if parent else {}
    edits, stage = remove_on_edits(crate, sources, edits, (parent or {}).get("raw_pointer_types_removed", 0), diagnose,
                                   expected_sha=(parent or {}).get("candidate_sources_sha256"))
    result = dict(stage, foreign_declaration_parent=parent)
    for field in ("bounded_cmp", "bounded_parser"):
        if field in (parent or {}):
            result[field] = parent[field]
    return edits, result


def remove_on_edits(crate, sources, edits, previous_count, diagnose, *, expected_sha=None):
    """Run rustc on the actual staged files, restoring them even when diagnostics fail."""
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
        if expected_sha is not None and input_hash != expected_sha:
            raise ValueError("foreign declaration diagnostics would use different compiler sources")
        removed, facts = diagnose(crate, selected)
    edits = {**edits, **removed}
    total = sum(len(POINTER.findall((crate / n).read_bytes())) - len(POINTER.findall(data)) for n, data in edits.items())
    if total != previous_count + facts["raw_pointer_types_removed"]:
        raise ValueError("combined foreign declaration recount differs")
    return edits, dict(selected_foreign_declarations=facts, diagnostic_sources_sha256=input_hash, raw_pointer_types_removed=total)


def recorded(row):
    def apply(crate, sources):
        return transform(crate, sources, row["foreign_declaration_parent"],
                         lambda c, s: apply_spans(c, s, row["selected_foreign_declarations"]["ranges"]))
    return apply


def adopt(link, key, parent, output, prior_link, prior_folder):
    """Reuse a cold declaration build only at the same compiler inputs and archive bytes."""
    prior = json.loads((prior_folder / "pilot.json").read_bytes())
    archive = Path(key).name
    old_release, release = (json.loads(p.read_bytes()) for p in (prior_link, link))
    if (prior["archive"] != key or prior.get("ranges") is None
            or prior["candidate_sha256"] != prior["control_sha256"]
            or prior["control_sha256"] != old_release["source_library_sha256"][key]
            or prior["control_sha256"] != (parent or {}).get("candidate_sha256", release["source_library_sha256"][key])
            or prior["control_binary_sha256"] != old_release["binary"]["sha256"]
            or digest(prior_folder / archive) != prior["candidate_sha256"]
            or cargo_origin(release, key) != cargo_origin(old_release, key)):
        raise ValueError("historical declaration archive differs from the selected build")
    if parent and (parent["archive"] != key or parent["control_sha256"] != release["source_library_sha256"][key]):
        raise ValueError("wrong compiler parent for the historical declaration archive")
    dry = direct_receipt if direct_crate(cargo_origin(release, key)) is not None else replay
    historical = dry(prior_link, key, transform=lambda c, s: apply_spans(c, s, prior["ranges"]))
    if dict(historical, candidate_sha256=prior["candidate_sha256"]) != prior:
        raise ValueError("historical compiler source replay differs")
    def diagnose(crate, selected):
        if source_list_digest(selected) != prior["parent_sources_sha256"]:
            raise ValueError("historical declaration diagnostics belong to different compiler inputs")
        return apply_spans(crate, selected, prior["ranges"])
    def apply(crate, sources):
        return transform(crate, sources, parent, diagnose)
    row = dry(link, key, transform=apply)
    if (row["diagnostic_sources_sha256"] != prior["parent_sources_sha256"]
            or row["candidate_sources_sha256"] != prior["candidate_sources_sha256"]
            or row["compiler_selected_sources"] != prior["compiler_selected_sources"]
            or any(prior.get(k) != v for k, v in row["selected_foreign_declarations"].items())):
        raise ValueError("declarations were diagnosed on different compiler inputs")
    row["candidate_sha256"] = prior["candidate_sha256"]
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "archive"
        stage.mkdir()
        copyfile(prior_folder / archive, stage / archive)
        if digest(stage / archive) != row["candidate_sha256"]:
            raise ValueError("copied historical archive differs")
        (stage / "pilot.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
        from build_staged_c_strings import publish
        publish(stage, output, archive)
    return row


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
    cli.add_argument("--adopt", nargs=2, type=Path, metavar=("PRIOR_RELEASE", "COLD_ARCHIVE"))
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
        parent = selection["archives"].get(a.archive, {}).get("pilot")
        row = (adopt(a.link, a.archive, parent, a.output, *a.adopt) if a.adopt else build(a.link, a.archive, parent, a.output))
        print(row["selected_foreign_declarations"]["raw_pointer_types_removed"])
    else:
        cli.error("supply link, selection, archive and output")
