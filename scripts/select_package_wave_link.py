#!/usr/bin/env python3
"""Find a canonically checked executable with the exact archive bytes needed by an applet wave."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path

from grouped_small_batches import PACKAGES
from package_pointer_batches import compiler_keys, package_groups
from qualify_projected_archives import checked_executable
from verify_package_pointer_wave import wave_inputs
from verify_unused_type_rebase import digest, read, write_result


def select(control, source, queue, index, groups):
    waves = read(queue)
    if waves != package_groups() or not 1 <= index <= len(waves):
        raise ValueError("expected a current applet wave")
    wave = waves[index - 1]
    source_hash = digest(source)
    release, compiler = read(control), read(source)
    control_hash = digest(control)
    if compiler["parent_link_sha256"] != control_hash:
        raise ValueError("wave selection belongs to another compiler control")
    keys = compiler_keys(control, wave)
    names = set(wave["archives"])
    package = PACKAGES[wave["package"]]
    original = release["source_library_sha256"]
    sources = original.copy()
    sources.update({key: row["pilot"]["candidate_sha256"] for key, row in compiler["archives"].items()})
    candidates = []
    for group in sorted(set(groups)):
        report_path, manifest_path = group / "verified.json", group / "selection.json"
        elf = group / "linked/rustbox"
        if not all(p.is_file() for p in (report_path, manifest_path, elf)):
            continue
        # Some older experiments use verified.json for a different tool.
        manifest = read(manifest_path)
        if manifest.get("parent_link_sha256") != control_hash or not isinstance(manifest.get("archives"), dict):
            continue
        try:
            pins = wave_inputs(keys, original, compiler["archives"], manifest["archives"])
        except ValueError:
            continue
        report = read(report_path)
        commands = report.get("commands", {})
        if report.get("selection_sha256") != digest(manifest_path) or commands.get("side") != "candidate":
            continue
        cached = sum(row["passed"] for cc in ("gcc", "clang") for name, row in
                     commands["suites"].get(package + "-" + cc, {}).get("batches", {}).items()
                     if name in names and row.get("invocation_sha256"))
        # Prefer an executable matching the entire selected runtime. Then prefer
        # the most existing wave comparisons before paying to run them again.
        physical = original.copy()
        physical.update({key: row["pilot"]["candidate_sha256"] for key, row in manifest["archives"].items()})
        if physical.keys() != sources.keys():
            continue
        different = sum(physical[key] != checksum for key, checksum in sources.items())
        candidates.append((different, -cached, str(group), digest(report_path), pins))
    if not candidates:
        return None
    for different, neg_cached, path, proof_hash, pins in sorted(candidates):
        group = Path(path)
        try:
            linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
            if (pins != wave_inputs(keys, original, compiler["archives"], linked)
                    or digest(group / "verified.json") != proof_hash):
                continue
        except (FileNotFoundError, ValueError):
            continue
        if digest(source) != source_hash:
            raise ValueError("source selection changed during wave lookup")
        return dict(group=path, wave=index, public_names=len(wave["public_names"]), archive_sha256=pins,
                    binary_sha256=commands["binary_sha256"], physical_evidence_sha256=proof_hash,
                    compiler_selection_sha256=source_hash, other_archive_differences=different,
                    previously_fingerprinted_cases=-neg_cached, matching_manifests=len(candidates))
    return None


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "source", "queue", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--wave", required=True, type=int)
    cli.add_argument("groups", type=Path, nargs="+", help="group directories with selection.json and verified.json")
    a = cli.parse_args()
    result = select(a.control, a.source, a.queue, a.wave, a.groups)
    if result is None:
        cli.exit(1, "No completed executable matches this wave's archive inputs.\n")
    write_result(a.output, result)
