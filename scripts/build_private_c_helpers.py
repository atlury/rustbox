#!/usr/bin/env python3
"""Remove closed groups of unannotated private C functions confirmed unused by rustc."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_closed_inlines import compiler_sites, direct_sites, substitution
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest, layout
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import read

SCANNER = "private-c-helpers"
SOURCE = ROOT / "tools/private-inlines/src/bin" / (SCANNER + ".rs")
MARKER = ".rustbox-private-c-helpers"


def apply(crate, sources, sites, scanner=None):
    changed, facts = substitution(crate, sources, sites, scanner or syntax_tool(SCANNER))
    facts["private_c_helper_scanner_sha256"] = digest(SOURCE)
    return changed, facts


def recorded(row):
    def transform(crate, sources):
        return apply(crate, sources, row["dead_sites"])
    return transform


def build(link, key, output):
    origin = cargo_origin(read(link), key)
    if direct_crate(origin) is not None:
        build_pair(link, output, key, Path(__file__).name, ["--direct", key],
                   None, replay_from_receipt=recorded)
    else:
        stage_selected_archive(link, output, key, MARKER, Path(__file__).name, linux_scratch=True)
        replay(link, key, output, transform=recorded(read(output / "pilot.json")))


def verify(link, key, folder):
    row = read(folder / "pilot.json")
    if direct_crate(cargo_origin(read(link), key)) is None:
        replay(link, key, folder, transform=recorded(row))
    else:
        restored = direct_receipt(link, key, recorded(row))
        restored["candidate_sha256"] = digest(folder / Path(key).name)
        if restored != row:
            raise ValueError("private C helper archive differs from its compiler inputs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("link", "output", "mounted"):
        parser.add_argument("--" + field, type=Path)
    parser.add_argument("--archive")
    parser.add_argument("--direct")
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    if args.mounted:
        _, target = layout(args.mounted)

        def cargo(crate, sources):
            return apply(crate, sources, compiler_sites(crate, sources, ROOT / target))

        compile_mounted_sources(args.mounted, cargo, MARKER, allow_identical=True)
    elif args.direct:
        def direct(crate, sources, compiler):
            with TemporaryDirectory() as tmp:
                return apply(crate, sources, direct_sites(crate, sources, compiler, Path(tmp)))

        mounted_pair(Path("/trial/release.json"), Path("/trial/result"), args.direct,
                     direct, allow_identical=True, use_compiler=True)
    elif args.link and args.output and args.archive:
        if args.replay:
            verify(args.link, args.archive, args.output)
        else:
            build(args.link, args.archive, args.output)
    else:
        parser.error("supply --link, --archive and --output")
