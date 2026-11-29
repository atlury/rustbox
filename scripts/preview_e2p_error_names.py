#!/usr/bin/env python3
"""Qualify the three packed E2fsprogs error-name archives together in the complete Linux ELF."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
import sys

from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import E2FSPROGS_PROGRAMS, coalesce_identical_archive_members, namespace_e2fsprogs_programs, undefined_symbols
from preview_cargo_multicall import engine_mapper, preview_link

PACKAGE = ROOT / "tests/e2fsprogs-error-names"
BUILD = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")


def check_engine_symbols(expected, observed, debugfs=None, archive=None):
    """A private Rust trie call may compile entirely inside its caller."""
    if expected == observed:
        return {}
    if debugfs is not None and archive is not None:
        original = json.loads((ROOT / "batches/e2fsprogs-unicode-symbols.json").read_bytes())["trie"]["debugfs"]
        symbol, = original["added"]
        if (debugfs["control_sha256"] == original["after"] and not original["removed"]
                and symbol in expected["debugfs"] and symbol not in observed.get("debugfs", ())
                and observed == dict(expected, debugfs=[s for s in expected["debugfs"] if s != symbol])
                and symbol not in undefined_symbols(archive)):
            return {"debugfs_absent_private_trie_symbol": symbol}
    raise ValueError("E2fsprogs namespace differs for " + ", ".join(
        name for name in sorted(expected.keys() | observed.keys()) if expected.get(name) != observed.get(name)))


def acl_iterator_symbols(expected, observed, selected):
    """Account for the two measured core::iter::Zip instantiations from the ACL codec."""
    from cargo_source_parent import compiler_layers
    adjusted, additions = expected.copy(), {}
    pin = json.loads((ROOT / "batches/e2fsprogs-acl-iterator-symbols.json").read_bytes())
    for engine, receipt in selected.items():
        added = (set(observed[engine]) - set(expected[engine])) & set(pin["added"])
        if not added:
            continue
        row = next((layer for layer in compiler_layers(receipt)
                    if "e2fs-acl-bytes" in layer.get("ffi_passes", {})), None)
        if not row or Path(row["archive"]).name != f"lib{engine}_audit.a":
            raise ValueError(f"{engine} has an ACL iterator without its compiler input")
        facts = row["ffi_passes"]["e2fs-acl-bytes"]["facts"]
        if any(facts[key] != pin[key] for key in ("helper_sha256", "wrappers_sha256", "canonical_sha256")):
            raise ValueError(f"unrecognized ACL codec in {engine}")
        adjusted[engine] = sorted(set(expected[engine]) | added)
        additions[engine] = sorted(added)
    return adjusted, additions


def engine_inputs(release, selected, directories, *, control_hash=None, capture=None):
    inputs = release["source_library_sha256"]
    runtime, = [ROOT / key for key in inputs if Path(key).name == "libprocps_ng_4_0_7_normalized_audit.a"]
    if digest(runtime) != inputs[str(runtime.relative_to(ROOT))]:
        raise ValueError("unexpected shared Rust runtime archive")

    from grouped_engine_control import installed_control
    cached = installed_control(release, control_hash, "e2fsprogs") if control_hash else None
    map_engines = engine_mapper(namespace_e2fsprogs_programs, installed=cached, capture=capture, family="e2fsprogs")

    def prepare(which, stage):
        libraries = {}
        hashes = {}
        for engine in E2FSPROGS_PROGRAMS:
            archive_name = "lib" + engine + "_audit.a"
            if engine not in selected:
                libraries[engine] = BUILD / "src/.rustbox-e2fsprogs-runtime" / engine / archive_name
                continue
            row = selected[engine]
            key = row["archive"]
            folder = directories[engine]
            if (json.loads((folder / "pilot.json").read_bytes()) != row or Path(key).name != archive_name
                    or inputs[key] != row["control_sha256"]):
                raise ValueError("incomplete archive qualification for " + engine)
            archive = ROOT / key if which == "parent" else folder / archive_name
            hashes[engine] = digest(archive)
            if hashes[engine] != row["control_sha256" if which == "parent" else "candidate_sha256"]:
                raise ValueError("unexpected linker input for " + engine)
            built, members, _ = coalesce_identical_archive_members(runtime, archive, stage / "coalesced" / engine, engine)
            if members != release["e2fsprogs_coalesced_runtime_members"][engine]:
                raise ValueError("different Rust runtime selection for " + engine)
            libraries[engine] = built
        mapped, symbols = map_engines(which, libraries, stage)
        from build_e2fsprogs_private_exports import candidate_symbols
        expected = candidate_symbols(release, selected) if which == "candidate" else release["e2fsprogs_namespaced_symbols"]
        additions = {}
        if which == "candidate":
            expected, additions = acl_iterator_symbols(expected, symbols, selected)
        row = selected.get("debugfs") if which == "candidate" else None
        details = check_engine_symbols(expected, symbols, row, libraries.get("debugfs"))
        if additions:
            details["acl_private_iterator_symbols"] = additions
        return list(mapped.values()), {mapped[engine] for engine in selected}, dict(engine_sha256=hashes, **details)

    return prepare


def compare_public_commands(elf, stage, minimum_names):
    driver = ROOT / "tests/e2fsprogs-multicall-differential.py"
    comparisons = {}
    for cc in ("gcc", "clang-18"):
        report = stage / (cc + ".json")
        subprocess.run([sys.executable, "-B", driver, "--canonical-root", "/rustbox-e2fsprogs/stage-" + cc,
                        "--rustbox", elf, "--output", report], check=True)
        result = json.loads(report.read_bytes())
        if result["cases"] != result["passed"] or result["native_names"] < minimum_names:
            raise ValueError("incomplete E2fsprogs multicall comparisons")
        comparisons[cc] = {k:v for k,v in result.items() if k != "records"}
    return comparisons


def preview(parent, log, batch, output):
    batch = batch.resolve()
    raw = parent.read_bytes()
    release = json.loads(raw)
    receipt = ROOT / "evidence/e2fsprogs-packed-error-names-archives.json"
    proof = json.loads(receipt.read_bytes())
    selected = proof["api"]["archive_checks"]
    if (set(selected) != {"debugfs", "dumpe2fs", "tune2fs"} or proof["parent_link_report_sha256"] != digest(parent)
            or proof["public"]["elf_sha256"] != release["binary"]["sha256"]):
        raise ValueError("expected all three qualified archives on the selected parent")
    prepare = engine_inputs(release, selected, {engine: batch / engine for engine in selected})

    def exercise(elf, stage):
        public = json.loads(subprocess.check_output([sys.executable, "-B", PACKAGE / "images.py", elf]))
        if any(public[k] != v for k, v in proof["public_baseline"].items() if k != "elf_sha256"):
            raise ValueError("full executable differs from the canonical ext2 image comparisons")
        comparisons = compare_public_commands(elf, stage, len(selected))
        return dict(ext2_images=public, public_commands=comparisons, archive_evidence_sha256=digest(receipt))

    preview_link(parent, raw, log, output, prepare, exercise)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("parent", "log", "batch", "output"):
        p.add_argument(arg, type=Path)
    a = p.parse_args()
    preview(a.parent, a.log, a.batch, a.output)
