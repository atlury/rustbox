#!/usr/bin/env python3
"""Cold-build source-closed package removals and compare the combined multicall with each canonical package."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import build, PACKAGE_EXPORTS, UNUSED_LAYOUTS
from package_private_exports import measured_source
from qualify_projected_archives import checked_executable
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import digest, read, write_result


def qualify(control, source, inventories, base, linker_log, output):
    output.mkdir(parents=True, exist_ok=True)
    with (output / "build.lock").open("a") as lock, census_scanners():
        fcntl.flock(lock, fcntl.LOCK_EX)
        selection = read(source)
        if selection["parent_link_sha256"] != digest(control):
            raise ValueError("selected compiler inputs belong to another release")
        rows, args = {}, []
        for inventory in inventories:
            checksum = digest(inventory)
            for key, nomination in sorted(read(inventory)["archives"].items()):
                if key in rows:
                    raise ValueError(f"overlapping package archives in supplied inventories: {key}")
                parent = selection["archives"][key]["pilot"]
                _, expected, _ = measured_source(parent["candidate_sources_sha256"], key=key,
                                                  archive_hash=parent["candidate_sha256"], inventory_hash=checksum)
                if nomination != expected:
                    raise ValueError("inventory differs from the measured archive")
                cold = output / ("cold-" + nomination["family"] + "-" + checksum[:12])
                passes = [PACKAGE_EXPORTS, UNUSED_LAYOUTS]
                if not cold.exists():
                    print("Building", key, flush=True)
                    build(control, key, parent, passes, cold)
                row = read(cold / "pilot.json")
                facts = row["ffi_passes"][PACKAGE_EXPORTS]["facts"]
                if (row["archive"] != key or row["ffi_parent"] != parent or row["ffi_order"] != passes
                        or row["candidate_sha256"] != digest(cold / Path(key).name)
                        or facts["inventory_sha256"] != checksum or facts["raw_pointer_types_removed"] != nomination["pointer_types"]):
                    raise ValueError(f"cached archive differs from its approved source changes: {key}")
                rows[key] = dict(inventory_sha256=checksum, pilot_sha256=digest(cold / "pilot.json"),
                                 archive_sha256=row["candidate_sha256"], source_sha256=row["candidate_sources_sha256"],
                                 gain=row["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"])
                args.extend(["--identical" if row["candidate_sha256"] == row["control_sha256"] else "--replace", cold])
                write_result(output / "progress.json", rows)
        if not rows:
            raise ValueError("no approved archives in the supplied inventories")
        group = output / "physical"
        if not (group / "verified.json").exists():
            subprocess.run([sys.executable, "-B", "scripts/qualify_package_rebuilds.py", control, base,
                            linker_log, group, "--linux-archive-cache", *args], check=True)
        linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
        for key, row in rows.items():
            if linked[key]["pilot"]["candidate_sha256"] != row["archive_sha256"] or linked[key]["pilot"]["candidate_sources_sha256"] != row["source_sha256"]:
                raise ValueError(f"grouped linker inputs differ from the measured source for {key}")
        result = dict(archives=rows, commands=commands, linked_evidence_sha256=digest(group / "verified.json"),
                      source_selection_sha256=digest(source))
        write_result(output / "qualified.json", result)
        return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "source", "base", "linker_log", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--inventory", type=Path, action="append", required=True)
    a = cli.parse_args()
    qualify(a.control, a.source, a.inventory, a.base, a.linker_log, a.output)
