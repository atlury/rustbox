#!/usr/bin/env python3
"""Check the fast grouped Inetutils parent path and the original linker argument for each slot."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from grouped_inetutils_control import BUILD, REFERENCE, adapter
from link_rustbox_multicall import INETUTILS_PROGRAMS
from preview_cargo_multicall import linker_arguments
from verify_unused_type_rebase import ROOT, digest, read, write_result


def verify(control, log, output):
    release = read(control)
    control_hash = digest(control)
    args = linker_arguments(log)
    proof = read(REFERENCE)
    keys = release["source_library_sha256"]
    package = ROOT / "work/analysis/inetutils-2.8/program-translations/cargo-target/release"
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        def check(name):
            source = package / f"lib{name}_audit.a"
            def candidate(path, residues, link, directory):
                return path, list(residues)
            namespace = adapter(source, release, control_hash, candidate)
            archive, objects = namespace(source, [], release, stage)
            candidate_path = stage / "candidate" / source.name
            if namespace(candidate_path, [], release, stage) != (candidate_path, []):
                raise ValueError("changed candidate skipped symbol isolation")
            pins = proof["archives"][name]["mapped_sha256"]
            hashes = {}
            for slot in [archive, *objects]:
                installed = BUILD / slot.relative_to(stage)
                if not slot.is_symlink() or slot.resolve() != installed.resolve() or args.count(str(installed)) != 1:
                    raise ValueError(f"incorrect linker position for {slot}")
                hashes[slot.name] = digest(slot)
            if hashes != pins:
                raise ValueError(f"incorrect installed inputs for {name}")
            return name, dict(source_sha256=keys[str(source.relative_to(ROOT))], installed=hashes)
        with ThreadPoolExecutor(max_workers=3) as pool:
            engines = dict(pool.map(check, INETUTILS_PROGRAMS))
    binary = digest(BUILD / "src/rustbox")
    if binary != release["binary"]["sha256"]:
        raise ValueError("control ELF differs from pinned input")
    write_result(output, dict(control_sha256=control_hash, executable_sha256=binary, reference_sha256=digest(REFERENCE), engines=engines))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "log", "output"):
        p.add_argument(arg, type=Path)
    a = p.parse_args()
    verify(a.control,a.log,a.output)
