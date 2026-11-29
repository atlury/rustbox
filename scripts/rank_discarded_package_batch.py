#!/usr/bin/env python3
"""Use one complete compiler-source replay to check private functions against several tested Linux links."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from private_export_groups import PACKAGE_ARCHIVES
from qualify_unused_type_batch import inspect_selection
from rank_discarded_c_exports import export_package_inventory, rank
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import digest, read, write_result


def run(control, selection, schedule, output, nm):
    plan = read(schedule)
    pinned = digest(selection)
    if pinned != plan["parent"] or not plan["groups"]:
        raise ValueError("package schedule requires its exact compiler selection and a tested link")
    packages = [p for group in plan["groups"].values() for p in group]
    if plan.get("group_sha256") is not None and set(plan["group_sha256"]) != set(plan["groups"]):
        raise ValueError("schedule must pin every listed link receipt")
    if len(set(packages)) != len(packages) or set(packages) - PACKAGE_ARCHIVES.keys():
        raise ValueError("unrecognized or repeated package")
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as tmp, census_scanners():
        store = Path(tmp)
        files = defaultdict(list)
        def save(archive, module, checksum, data):
            parts = archive.parts
            if len(parts) < 3 or parts[2] not in packages or archive.name != PACKAGE_ARCHIVES[parts[2]][1]:
                return
            token = checksum.hex()
            if sha256(data).hexdigest() != token:
                raise ValueError(f"compiler bytes changed for {module}")
            dest = store / token
            if not dest.exists():
                dest.write_bytes(data)
            files[parts[2]].append((archive, module, checksum))
        selected, checksum = inspect_selection(control, selection, save)
        if checksum != pinned or files.keys() != set(packages):
            raise ValueError("source replay missed a scheduled package")
        for group_path, names in plan["groups"].items():
            group = Path(group_path)
            receipt = digest(group / "verified.json")
            if "group_sha256" in plan and plan["group_sha256"][group_path] != receipt:
                raise ValueError(f"tested group has changed: {group}")
            dest = output / (receipt[:12] + "-" + pinned[:12])
            dest.mkdir(exist_ok=True)
            def visit(candidate_control, candidate_selection, collect):
                if (candidate_control != control or candidate_selection != selection or digest(control) != selected["parent_link_sha256"]
                        or digest(selection) != pinned):
                    raise ValueError("compiler selection changed after replay")
                for package in names:
                    for archive, module, checksum in files[package]:
                        data = (store / checksum.hex()).read_bytes()
                        if sha256(data).digest() != checksum:
                            raise ValueError(f"temporary compiler file changed for {module}")
                        collect(archive, module, checksum, data)
                return selected, pinned
            ranking = rank(control, selection, group / "linked/link.map.gz", group / "linked/rustbox", nm,
                           tested_group=group, private_groups=dest / "closed.json", packages=names, compiler_inputs=visit)
            write_result(dest / "rank.json", ranking)
            export_package_inventory(dest / "rank.json", dest / "closed.json", selection, group, dest / "inventory.json")
            print(", ".join(names), read(dest / "inventory.json")["pointer_types"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "selection", "schedule", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--nm", default="nm")
    args = parser.parse_args()
    run(args.control, args.selection, args.schedule, args.output, args.nm)
