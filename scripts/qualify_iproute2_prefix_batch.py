#!/usr/bin/env python3
"""Link a complete ranked routing batch once and bind its source and command checks to that ELF."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from pathlib import Path
import subprocess
import sys

from check_iproute2_prefix_inputs import check_archives, check_reads
from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, digest, read, write_result


def link_inputs(control, previous, report, archives):
    base = read(previous)
    if digest(control) != report["control_sha256"] or base["parent_link_sha256"] != report["control_sha256"]:
        raise ValueError("the physical baseline and ranked engines need the same compiler control")
    expected = {key: item["pilot"] for key, item in base["archives"].items()}
    flags = []
    changed = set()
    for archive, checksum in sorted(archives.items()):
        row = read(archive.parent / "pilot.json")
        key = row["archive"]
        source = report["archives"][key]
        if key in changed or row["candidate_sha256"] != checksum or row["candidate_sources_sha256"] != source["final_sources_sha256"]:
            raise ValueError(f"inconsistent ranked archive {archive}")
        if key in expected and expected[key]["candidate_sources_sha256"] not in (
                source["selected_sources_sha256"], source["final_sources_sha256"]):
            raise ValueError(f"{archive.name} would replace an independently changed source selection")
        flags.extend(["--identical" if row["control_sha256"] == checksum else "--replace", archive.parent])
        expected[key] = row
        changed.add(key)
    if not changed or changed != report["archives"].keys():
        raise ValueError("the physical link needs the complete ranked archive set")
    return flags, expected


def qualify(control, previous, link_log, inputs, ranking, engines, output, *, prepare_link=False):
    report = read(inputs)
    archives = check_archives(report, ranking, engines, built_only=prepare_link)
    flags, expected = link_inputs(control, previous, report, archives)
    output.mkdir(parents=True, exist_ok=True)
    memory = output / "read-bounds.json"
    check_reads(archives, memory)
    group = output / "physical"
    subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py",
                    control, previous, link_log, group, "--linux-archive-cache", *flags], check=True)
    tested, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
    if {key: item["pilot"] for key, item in tested.items()} != expected:
        raise ValueError("the linked executable differs from the selected archives")
    if prepare_link:
        return
    rows = {}
    for archive, checksum in archives.items():
        name = archive.parent.name
        receipt = engines / (name + ".json")
        rows[name] = dict(archive_sha256=checksum, source_sha256=read(receipt)["archive"]["candidate_sources_sha256"],
                          qualification_sha256=digest(receipt))
    write_result(output / "batch.json", dict(archives=rows, commands=commands, source_report_sha256=digest(inputs),
                 read_bounds=read(memory), group_sha256=digest(group / "verified.json")))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "link_log", "inputs", "ranking", "engines", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--prepare-link", action="store_true",
                     help="link all compiled engines and run multicall tests while per-engine command comparisons finish")
    args = cli.parse_args()
    qualify(args.control, args.previous, args.link_log, args.inputs, args.ranking, args.engines, args.output,
            prepare_link=args.prepare_link)
