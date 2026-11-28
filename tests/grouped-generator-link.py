#!/usr/bin/env python3
"""Reproduce the production linker inputs for six scheduled archive families."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from grouped_package_commands import PACKAGES
from grouped_small_batches import BUILD, ROOT, digest, read
from preview_cargo_multicall import linker_arguments
from qualify_unused_type_batch import PACKAGES as namespacers
from qualify_iproute2_combined_names import write_result


def verify(control, schedule, link_log, output):
    release = read(control)
    scheduled = read(schedule)
    if scheduled["control_sha256"] != digest(control):
        raise ValueError("scheduled compiler inputs have a different control")
    argv = linker_arguments(link_log)
    def check(key):
        archive = Path(key)
        package = archive.parts[2]
        inputs = release["source_library_sha256"]
        parent = ROOT / archive
        residues = [ROOT / k for k in inputs if Path(k).parent == Path(*archive.parts[:3]) / "hybrid-artifacts/c-residue"
                    and k.endswith(".o")]
        if digest(parent) != inputs[key] or any(digest(p) != inputs[str(p.relative_to(ROOT))] for p in residues):
            raise ValueError(f"original compiler inputs differ for {package}")
        with TemporaryDirectory() as tmp:
            stage = Path(tmp)
            mapped, objects = namespacers[package](parent, sorted(residues), release, stage)
            slots = {}
            for path in [mapped, *objects]:
                slot = (ROOT if package == "pkgconf-3.0.11" else BUILD) / path.relative_to(stage)
                observed = digest(path)
                positions = [i for i, arg in enumerate(argv) if arg == str(slot)]
                expected = 2 if package == "procps-ng-4.0.7" else 1
                if str(slot) in slots or len(positions) != expected or digest(slot) != observed:
                    raise ValueError(f"failed to reproduce linker argument {slot}")
                slots[str(slot)] = dict(sha256=observed, argv_positions=positions)
            print(package, len(slots), flush=True)
            record = dict(archive=key, archive_sha256=inputs[key], linker_inputs=slots)
            write_result(output.parent / (package + "-slots.json"), record)
            return package, record
    keys = [key for group in scheduled["cohorts"] for key in group if Path(key).parts[2] in PACKAGES]
    if len(keys) != len(PACKAGES) or {Path(k).parts[2] for k in keys} != PACKAGES:
        raise ValueError("expected all six archive families in the compiler schedule")
    with ThreadPoolExecutor(max_workers=2) as workers:
        rows = dict(workers.map(check, keys))
    write_result(output, dict(control_sha256=digest(control), schedule_sha256=digest(schedule), archives=rows))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "schedule", "link_log", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    verify(args.control, args.schedule, args.link_log, args.output)
