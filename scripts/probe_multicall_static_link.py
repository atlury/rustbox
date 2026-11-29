#!/usr/bin/env python3
"""Replay the Linux multicall link with the 38 explicit libraries available as archives."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from grouped_engine_control import BUILD
from multicall_elf_linkage import inspect
from preview_cargo_multicall import linker_arguments
from verify_unused_type_rebase import ROOT, digest, read, write_result


def probe(control, linker_log, directory, output, group):
    pin = read(ROOT / "evidence/multicall-static-archive-inputs.json")["static_archive_inputs"]
    release = read(control)
    if digest(BUILD / "src/rustbox") != release["binary"]["sha256"]:
        raise ValueError("static probe requires the original multicall release volume")
    if {p.name for p in directory.glob("lib*")} != {f"lib{n}.a" for n in pin["missing"]}:
        raise ValueError("provider directory must contain exactly the two supplementary libraries")
    new = {}
    for name, row in pin["libraries"].items():
        if row:
            if digest(Path(row["filename"])) != row["sha256"]:
                raise ValueError(f"system archive changed for {name}")
        else:
            new[name] = digest(directory / f"lib{name}.a")
    output.mkdir(parents=True, exist_ok=True)
    name = "grouped-system-libraries" if group else "original-library-order"
    args = linker_arguments(linker_log)
    cmd = [args[0], "-static", "-L" + str(directory.resolve()), *args[1:]]
    if group:
        libraries = dict.fromkeys(x for x in args if x.startswith("-l"))
        cmd += ["-Wl,--start-group", *libraries, "-Wl,--end-group"]
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        elf = stage / "rustbox"
        cmd[cmd.index("-o") + 1] = str(elf)
        cmd[cmd.index("-Wl,-Map=src/rustbox.map")] = "-Wl,-Map=" + str(stage / "link.map")
        log = output / (name + ".log")
        with log.open("w") as stream:
            rc = subprocess.run(cmd, cwd=BUILD, stdout=stream, stderr=subprocess.STDOUT).returncode
        diagnostics = log.read_text()
        def names(pattern):
            return sorted(set(re.findall(pattern + r" [`‘']([^’']+)[’']", diagnostics)))
        result = dict(control_elf_sha256=release["binary"]["sha256"], compiler_control_sha256=digest(control),
                      linker_command_sha256=pin["linux_link_command_sha256"], system_inputs=len(pin["libraries"]),
                      added_archives=new, returncode=rc, undefined_symbols=names("undefined reference to"),
                      duplicate_definitions=names("multiple definition of"))
        if rc == 0:
            result.update(sha256=digest(elf), bytes=elf.stat().st_size, **inspect(elf))
            if result["interpreter"] or result["direct_needed"]:
                raise ValueError("linker produced a dynamically loaded executable")
            import shutil
            shutil.copy2(elf, output / (name + ".elf"))
        write_result(output / (name + ".json"), result)
        return rc


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "linker_log", "archive_directory", "output"):
        cli.add_argument(key, type=Path)
    cli.add_argument("--group-system-libraries", action="store_true")
    a = cli.parse_args()
    raise SystemExit(probe(a.control, a.linker_log, a.archive_directory, a.output, a.group_system_libraries))
