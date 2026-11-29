#!/usr/bin/env python3
"""Build a public applet wave and run both canonical compilers on one matching Linux executable."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from build_package_pointer_wave import build_wave
from cargo_archive_pilot import snapshot_driver_mount
from grouped_small_batches import PACKAGES
from package_pointer_batches import compiler_keys
from qualify_package_rebuilds import mounted, qualify
from select_package_wave_link import select
from verify_unused_type_rebase import ROOT, digest, read, write_result


def qualify_inputs(control, candidate, queue, index, empty, link_log, output, groups):
    match = select(control, candidate, queue, index, groups)
    if match:
        return match
    base = read(empty)
    if (base["archives"] or base["parent_link_sha256"] != digest(control)
            or base["parent_binary_sha256"] != read(control)["binary"]["sha256"]):
        raise ValueError("expected the original multicall compiler selection")
    wave = read(queue)[index - 1]
    selected = read(candidate)["archives"]
    changed, identical = [], []
    for key in compiler_keys(control, wave):
        if key in selected:
            item = selected[key]
            row = item["pilot"]
            entries = identical if row["candidate_sha256"] == row["control_sha256"] else changed
            entries.append(ROOT / item["directory"])
    if not changed:
        raise ValueError("no checked multicall executable matches the original wave inputs")
    group = output / "physical"
    from grouped_inetutils_control import CONTROL_VOLUME
    qualify(control, empty, link_log, group, changed, CONTROL_VOLUME,
            extra_identical=identical, linux_archive_cache=True)
    match = select(control, candidate, queue, index, [group])
    if match is None:
        raise ValueError("new executable differs from the wave's compiler sources")
    return match


def compare_commands(control, candidate, queue, index, wave, match, output):
    output.mkdir(parents=True, exist_ok=True)
    group = Path(match["group"])
    report = output / "canonical.json"
    with TemporaryDirectory(dir=output) as temporary:
        stage = Path(temporary)
        mounts = snapshot_driver_mount(stage)
        tests = stage / "tests"
        shutil.copytree(ROOT / "tests", tests, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        version = wave["package"]
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results",
                        "-v", f"rustbox-{version}:/rustbox-{PACKAGES[version]}:ro", *mounts,
                        "-v", f"{tests.resolve()}:/work/tests:ro", "-w", "/work",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "scripts/verify_package_pointer_wave.py",
                        mounted(control), mounted(candidate), mounted(queue), mounted(group),
                        "/results/canonical.json", "--wave", str(index)], check=True)
    result = read(report)
    expected = wave["canonical_cases_per_compiler"]
    if (result["compiler_selection_sha256"] != digest(candidate) or result["group"] != wave
            or result["physical_evidence_sha256"] != match["physical_evidence_sha256"]
            or result["binary_sha256"] != match["binary_sha256"] or result["archive_sha256"] != match["archive_sha256"]
            or set(result["compilers"]) != {"gcc", "clang"}
            or any(c["passed"] != expected or set(c["batches"]) != set(wave["archives"])
                   or sum(b["passed"] for b in c["batches"].values()) != expected for c in result["compilers"].values())):
        raise ValueError("incomplete canonical wave coverage")
    return result


def run(control, source, queue, index, empty, link_log, output):
    output.mkdir(parents=True, exist_ok=True)
    with (output / "run.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        candidate = build_wave(control, source, queue, index, output / "build")
        wave = read(queue)[index - 1]
        search = subprocess.run(["rg", "--files", "--no-ignore", "--hidden", "-0",
                                 str(ROOT / "work/analysis"), "-g", "verified.json"], stdout=subprocess.PIPE)
        if search.returncode != 1:  # rg exits with 1 for an empty result.
            search.check_returncode()
        groups = [Path(os.fsdecode(p)).parent for p in search.stdout.split(b"\0") if p]
        match = qualify_inputs(control, candidate, queue, index, empty, link_log, output, groups)
        result = compare_commands(control, candidate, queue, index, wave, match, output)
        match = dict(match, group=str(Path(match["group"]).resolve().relative_to(ROOT)))
        proof = dict(commands=result, executable_lookup=match, build_plan=read(output / "build/plan.json"))
        if candidate != source:
            proof["source"] = read(candidate.parent / "source.json")
        write_result(output / "qualified-wave.json", proof)
        return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "source", "queue", "empty", "link_log", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--wave", type=int, required=True)
    a = cli.parse_args()
    run(a.control, a.source, a.queue, a.wave, a.empty, a.link_log, a.output)
