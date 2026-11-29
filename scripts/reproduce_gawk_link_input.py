#!/usr/bin/env python3
"""Reproduce the pinned Gawk archive from its compiler input and check the complete control ELF."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from grouped_inetutils_control import BUILD
from link_rustbox_multicall import namespace_gawk_library
from preview_cargo_multicall import COMMAND_SHA, linker_arguments
from reproduce_iproute2_link_inputs import members
from verify_unused_type_rebase import ROOT, digest, read, write_result

SLOT = Path("src/.rustbox-gawk/libgawk_5_4_0_core.a")
PROOF = ROOT / "evidence/reproduced-gawk-link-input.json"
LINK_LOG = ROOT / "work/analysis/lz4-dictionary-final/build.log"


def regenerate(control, stage):
    release = read(control)
    key, = [p for p in release["source_library_sha256"] if Path(p).parts[2] == "gawk-5.4.0" and Path(p).name == SLOT.name]
    source = ROOT / key
    if digest(source) != release["source_library_sha256"][key] or digest(BUILD / "src/rustbox") != release["binary"]["sha256"]:
        raise ValueError("Gawk compiler archive or original executable differs")
    mapped, symbols = namespace_gawk_library(source, stage)
    if symbols != release["gawk_namespaced_symbols"] or mapped.relative_to(stage) != SLOT:
        raise ValueError("Gawk private symbol namespace differs")
    return mapped, dict(compiler_control_sha256=digest(control), binary_sha256=release["binary"]["sha256"],
                        linker_command_sha256=COMMAND_SHA, source=key, source_sha256=digest(source),
                        rebuilt_sha256=digest(mapped), slot=str(SLOT), private_symbols=len(symbols))


def reproduce(control, output, restore=False):
    with TemporaryDirectory() as scratch, TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(scratch)
        mapped, record = regenerate(control, stage)
        installed = BUILD / SLOT
        if restore:
            prior = read(PROOF)
            if any(prior.get(k) != v for k,v in record.items()):
                raise ValueError("restored GNU awk namespace differs from its control-link proof")
        else:
            before, after = members(installed), members(mapped)
            if [r[:3] for r in before] != [r[:3] for r in after]:
                raise ValueError("Gawk member names, headers or order differ")
            record["changed_members"] = {a[0].decode():dict(installed_sha256=a[3], rebuilt_sha256=b[3])
                                         for a,b in zip(before,after) if a[3] != b[3]}
            record["installed_sha256"] = digest(installed)
            args = linker_arguments(LINK_LOG)
            if args.count(str(installed)) != 1:
                raise ValueError("expected exactly one Gawk archive slot")
            args = [str(BUILD / "lib/.rustbox-libcoreutils.a") if a == "lib/libcoreutils.a" else a for a in args]
            args[args.index(str(installed))] = str(mapped)
            elf = stage / "rustbox"
            args[args.index("-o") + 1] = str(elf)
            args[args.index("-Wl,-Map=src/rustbox.map")] = "-Wl,-Map=" + str(stage / "link.map")
            subprocess.run(args, cwd=BUILD, check=True)
            if digest(elf) != record["binary_sha256"]:
                raise ValueError("corrected Gawk input did not reproduce the complete baseline ELF")
            record["original_map_sha256"] = digest(BUILD / "src/rustbox.map")
        ready = Path(tmp) / "ready"
        ready.mkdir()
        shutil.copyfile(mapped, ready / mapped.name)
        if not restore:
            write_result(ready / "proof.json", record)
        ready.rename(output)


def control_mount(control, volume):
    """Supply the byte-proven Gawk input for the exact compiler release and volume."""
    from grouped_inetutils_control import CONTROL_VOLUME
    if volume != CONTROL_VOLUME or not PROOF.is_file():
        return []
    prior = read(PROOF)
    if digest(control) != prior["compiler_control_sha256"]:
        return []
    release = read(control)
    if (prior["binary_sha256"] != release["binary"]["sha256"] or prior["linker_command_sha256"] != COMMAND_SHA
            or prior["slot"] != str(SLOT) or release["source_library_sha256"].get(prior["source"]) != prior["source_sha256"]):
        raise ValueError("Gawk namespace proof does not match the full linker inputs")
    cache = ROOT / "work/analysis/combined-ffi-progress/gawk-control-input"
    cache.parent.mkdir(exist_ok=True, parents=True)
    with cache.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not cache.is_dir():
            subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                            "-v", f"{ROOT}:/work:ro", "-v", f"{cache.parent}:/results",
                            "-v", volume + ":/rustbox-coreutils:ro", "-w", "/work", "rustbox-e2fsprogs:2026-11-24",
                            "python3", "-B", "scripts/reproduce_gawk_link_input.py", str(control.resolve().relative_to(ROOT)),
                            "/results/" + cache.name, "--restore"], check=True)
        archive = cache / SLOT.name
        if digest(archive) != prior["rebuilt_sha256"]:
            raise ValueError("cached GNU awk namespace differs from its verified linker input")
        return ["-v", f"{archive}:{BUILD / SLOT}:ro"]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--restore", action="store_true")
    args = cli.parse_args()
    reproduce(args.control, args.output, args.restore)
