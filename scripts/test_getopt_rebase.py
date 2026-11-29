#!/usr/bin/env python3
"""Verify staged source substitutions and reuse of an already qualified GNU archive."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, GETOPT_EXCHANGE, build
from qualify_getopt_permutation import cold, expected_stages, verified_stages
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import digest, read, write_result


@census_scanners()
def verify(control, selection, gawk):
    stages = [GETOPT_EXCHANGE, ARGP_COLUMNS, ARGP_INPUT]
    archive = read(gawk / "pilot.json")["archive"]
    if Path(archive).parts[2] != "gawk-5.4.0":
        raise ValueError("expected a cold GNU Gawk archive")
    with TemporaryDirectory() as directory:
        store = Path(directory) / "cold"
        if cold(control, gawk, store) != gawk or store.exists():
            raise ValueError("completed Gawk archive was rebuilt")
    staged = {}
    inputs = read(selection)["archives"]
    names = {"libhostname_audit.a", "libtftp_audit.a"}
    for key in expected_stages()[ARGP_INPUT]:
        if Path(key).name not in names:
            continue
        row = inputs[key]["pilot"]
        full = build(control, key, row, stages)
        if verified_stages(full) != stages:
            raise ValueError("combined replay omitted a GNU parser stage")
        for cut in (1, 2):
            partial = build(control, key, row, stages[:cut])
            if verified_stages(partial) != stages[:cut]:
                raise ValueError("partial replay applied unexpected stages")
            # There is no archive for this intermediate source projection.
            partial["candidate_sha256"] = None
            final = build(control, key, partial, stages[cut:])
            if final["candidate_sources_sha256"] != full["candidate_sources_sha256"] or verified_stages(final) != stages:
                raise ValueError("split replay changed a compiler input")
        altered = deepcopy(full)
        altered["ffi_passes"][ARGP_INPUT]["facts"]["helper_sha256"] = "0" * 64
        try:
            verified_stages(altered)
        except ValueError:
            pass
        else:
            raise ValueError("mutated helper identity was accepted")
        staged[key] = dict(source_sha256=full["candidate_sources_sha256"], split_after=[1, 2], tampered_helper_rejected=True)
    if {Path(k).name for k in staged} != names:
        raise ValueError("missing staged replay case")
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), staged=staged,
                gawk_archive_sha256=digest(gawk / Path(archive).name), redundant_cold_builds=0)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "gawk", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, verify(args.control, args.selection, args.gawk))
