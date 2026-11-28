#!/usr/bin/env python3
"""Replay a bounded parser on the exact compiler sources of an existing declaration cleanup."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import build_cmp_buffers as cmp_buffers
import build_curl_scheme_lookup as curl
import build_diff_script_runs as diff
from build_cascaded_declarations import transform as cascade
from build_checked_errno import replay
from build_stacked_declarations import source_digest
from build_unused_c_types import substitute as unused_types
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from check_cargo_private_inlines import digest
from prune_private_inlines import POINTER

MARKER = ".rustbox-bounded-parser-layer"
INPUT = ".rustbox-bounded-parser-parent.json"
PARSERS = {"curl-8.23.0": curl, "diffutils-3.12": diff}


def apply_module(crate, changed, parser):
    module = parser.MODULE
    original = (crate / module).read_bytes()
    intermediate = changed.get(module, original)
    with TemporaryDirectory() as tmp:
        view = Path(tmp)
        path = view / module
        path.parent.mkdir(parents=True)
        path.write_bytes(intermediate)
        last, bounds = parser.substitute(view, {module: sha256(intermediate).hexdigest()})
    if set(last) != {module}:
        raise ValueError("expected one bounded parser module")
    removed = len(POINTER.findall(intermediate)) - len(POINTER.findall(last[module]))
    if removed <= 0 or removed != bounds["raw_pointer_types_removed"]:
        raise ValueError("live parser recount differs from the source transformation")
    changed.update(last)
    return bounds


def transform(crate, sources, parent, tool=None, *, include_cmp=False):
    package = Path(parent["archive"]).parts[2]
    parser = PARSERS[package]
    if source_digest(sources, {}) != parent["parent_sources_sha256"]:
        raise ValueError("declaration cleanup belongs to a different source selection")
    if "unused_after_foreign" in parent:
        changed, facts = cascade(crate, sources, parent["foreign_declarations"], tool)
    elif "removed_declarations" in parent:
        changed, facts = unused_types(crate, sources, tool)
    else:
        raise ValueError("unsupported declaration cleanup")
    if (any(parent[k] != v for k, v in facts.items())
            or source_digest(sources, changed) != parent["candidate_sources_sha256"]):
        raise ValueError("intermediate source differs from the cold declaration build")

    bounds = apply_module(crate, changed, parser)
    result = dict(declaration_parent=parent, bounded_parser=bounds,
                  raw_pointer_types_removed=facts["raw_pointer_types_removed"] + bounds["raw_pointer_types_removed"])
    if include_cmp:
        if parser is not diff:
            raise ValueError("the bounded cmp buffers require the GNU Diffutils archive")
        result["bounded_cmp"] = apply_module(crate, changed, cmp_buffers)
        result["raw_pointer_types_removed"] += result["bounded_cmp"]["raw_pointer_types_removed"]
    return changed, result


def build(link, parent, output=None, *, include_cmp=False):
    key = parent["archive"]
    if json.loads(link.read_bytes())["source_library_sha256"].get(key) != parent["control_sha256"]:
        raise ValueError("declaration parent archive differs from link inputs")

    def apply(crate, sources):
        return transform(crate, sources, parent, include_cmp=include_cmp)

    if output is None:
        return replay(link, key, transform=apply)

    def prepare(crate):
        if include_cmp:
            (crate / ".rustbox-bounded-cmp").touch(exist_ok=False)
        with (crate / INPUT).open("x") as stream:
            json.dump(parent, stream)

    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "archive"
        stage_selected_archive(link, stage, key, MARKER, Path(__file__).name, prepare_crate=prepare,
                               linux_scratch=True)
        result = replay(link, key, stage, transform=apply)
        if result["candidate_sha256"] == parent["candidate_sha256"]:
            raise ValueError("bounded parser produced the same archive as the declaration-only build")
        stage.rename(output)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("mounted", "link", "selection", "output"):
        cli.add_argument("--" + name, type=Path)
    cli.add_argument("--package", choices=PARSERS)
    cli.add_argument("--include-cmp", action="store_true", help="also replace cmp sentinel walks")
    args = cli.parse_args()
    if args.mounted:
        def mounted(crate, sources):
            return transform(crate, sources, json.loads((crate / INPUT).read_bytes()), include_cmp=(crate / ".rustbox-bounded-cmp").is_file())
        compile_mounted_sources(args.mounted, mounted, MARKER, allow_identical=False)
    elif args.link and args.selection and args.package:
        rows = json.loads(args.selection.read_bytes())["archives"]
        row, = (v for k, v in rows.items() if Path(k).parts[2] == args.package)
        if digest(Path(row["directory"]) / Path(row["pilot"]["archive"]).name) != row["pilot"]["candidate_sha256"]:
            raise ValueError("declaration-only cold archive does not match its receipt")
        print(json.dumps(build(args.link, row["pilot"], args.output, include_cmp=args.include_cmp), sort_keys=True))
    else:
        cli.error("supply --link, --selection and --package")
