#!/usr/bin/env python3
"""Compare every archive in one applet wave with both pinned canonical compilers on a qualified multicall."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from grouped_small_batches import run_batches
from package_pointer_batches import compiler_keys, package_groups
from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import digest, read, write_result


def wave_inputs(keys, control_archives, selected, linked):
    pins = {}
    for key in keys:
        original = control_archives[key]
        def archive_hash(entries):
            if key not in entries:
                return original
            receipt = entries[key]["pilot"]
            if receipt["archive"] != key or receipt["control_sha256"] != original:
                raise ValueError(f"wave archive belongs to another build: {key}")
            return receipt["candidate_sha256"]
        expected = archive_hash(selected)
        if archive_hash(linked) != expected:
            raise ValueError(f"wave compiler archive differs from the physical link: {key}")
        pins[key] = expected
    return pins


def verify(control, source, queue, index, group, output):
    waves = read(queue)
    if waves != package_groups() or not 1 <= index <= len(waves):
        raise ValueError("unexpected public applet wave")
    wave = waves[index - 1]
    source_hash = digest(source)
    manifest = read(source)
    if manifest["parent_link_sha256"] != digest(control):
        raise ValueError("compiler source selection belongs to another release")
    elf = group / "linked/rustbox"
    linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", elf)
    linked_hash = digest(group / "verified.json")
    pins = wave_inputs(compiler_keys(control, wave), read(control)["source_library_sha256"], manifest["archives"], linked)
    results = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        local = root / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != commands["binary_sha256"]:
            raise ValueError("staged executable differs from the tested link")
        for cc in ("gcc", "clang"):
            stage = root / cc
            stage.mkdir(mode=0o755)
            _, result = run_batches(wave["package"], cc, local, stage, wave["archives"], verified=commands,
                                    checkpoints=output.parent / "command-batches")
            if result["passed"] != wave["canonical_cases_per_compiler"] or result["batches"].keys() != set(wave["archives"]):
                raise ValueError(f"incomplete {cc} oracle coverage for the wave")
            results[cc] = result
    if digest(elf) != commands["binary_sha256"] or source_hash != digest(source) or linked_hash != digest(group / "verified.json"):
        raise ValueError("multicall, source selection or canonical group changed during wave checks")
    extra = {}
    if wave["package"] == "util-linux-2.42.4":
        from build_ffi_cohort import LONGOPT
        from recount_identical_ffi import traversal_facts
        covered = [key for key in pins if LONGOPT in traversal_facts(manifest["archives"].get(key, {}).get("pilot"))]
        if covered:
            from test_util_linux_exclusive_commands import check
            oracle = ROOT / "evidence/util-linux-exclusive-option-commands-control.json"
            expected = dict(read(oracle), binary_sha256=commands["binary_sha256"])
            path = output.parent / "long-option-commands.json"
            if not path.exists():
                write_result(path, check(elf))
            compared = read(path)
            if (compared != expected or compared["comparisons"] != 224 or
                    compared["driver_sha256"] != digest(ROOT / "scripts/test_util_linux_exclusive_commands.py")):
                raise ValueError("public util-linux option diagnostics differ from the canonical conflict suite")
            extra["long_option_commands"] = dict(archives=sorted(covered), comparisons=compared["comparisons"],
                                                 report_sha256=digest(path), oracle_sha256=digest(oracle))
    write_result(output, dict(wave=index, group=wave, compiler_control_sha256=digest(control),
                              compiler_selection_sha256=source_hash, binary_sha256=commands["binary_sha256"],
                              queue_sha256=digest(queue), physical_evidence_sha256=linked_hash,
                              archive_sha256=pins, compilers=results, **extra))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for n in ("control", "source", "queue", "group", "output"):
        cli.add_argument(n, type=Path)
    cli.add_argument("--wave", type=int, required=True)
    a = cli.parse_args()
    verify(a.control, a.source, a.queue, a.wave, a.group, a.output)
