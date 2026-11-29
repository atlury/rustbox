#!/usr/bin/env python3
"""Run GNU group lookup comparisons against the actual object in an Inetutils release archive."""
# SPDX-License-Identifier: LGPL-3.0-or-later
import argparse
import re
from pathlib import Path
from shutil import copyfile
import subprocess
from tempfile import TemporaryDirectory

from test_inetutils_argp_input import CANONICAL, CASES, FIXTURE, LAYOUT_HASH, MODULE, SOURCE, checked_lookup, layout
from verify_unused_type_rebase import digest, write_result


def section_input(archive, stage):
    archive = archive.resolve()
    pinned = digest(archive)
    symbol = "_argp_input"
    output = subprocess.check_output(["nm", "-A", "-g", "-P", "--defined-only", archive],
                                     stderr=subprocess.DEVNULL, text=True)
    entries = [line for line in output.splitlines() if line.split()[1:3] == [symbol, "T"]]
    if len(entries) != 1:
        raise ValueError(f"expected one compiled {symbol} definition in {archive}")
    location = entries[0].split("]: ", 1)[0]
    member = location.removeprefix(str(archive) + "[")
    members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    if members.count(member) != 1:
        raise ValueError(f"ambiguous member {member}")
    old, renamed, isolated = (stage / n for n in ("original.o", "renamed.o", "compiled.o"))
    old.write_bytes(subprocess.check_output(["ar", "p", archive, member]))
    header = old.read_bytes()[:20]
    if header[:6] != b"\x7fELF\x02\x01" or header[16:20] != b"\x01\x00\x3e\x00":
        raise ValueError("lookup oracle requires an x86-64 ELF relocatable object")
    section = ".text." + symbol
    relocs = subprocess.check_output(["objdump", "-r", "-j", section, old], text=True)
    if re.search(r"(?m)^\s*[a-f0-9]+\s+R_", relocs):
        raise ValueError("lookup section has external relocations and needs whole-archive verification")
    subprocess.run(["objcopy", "--only-section=" + section, "--only-section=.note.GNU-stack",
                    "--keep-symbol=" + symbol, old, renamed], check=True)
    subprocess.run(["objcopy", "--redefine-sym", symbol + "=rustbox_argp_input", renamed, isolated], check=True)
    before, after = stage / "before.text", stage / "after.text"
    for obj, target in ((old, before), (isolated, after)):
        # Give objcopy an output path so it cannot rewrite the measured object.
        subprocess.run(["objcopy", "--dump-section", section + "=" + str(target), obj, stage / "dump.o"], check=True)
    size = len(before.read_bytes())
    if not size or before.read_bytes() != after.read_bytes():
        raise ValueError("compiled text changed during symbol isolation")
    bindings = subprocess.check_output(["nm", "-g", "-P", "--defined-only", isolated], text=True)
    fields = bindings.split()
    if len(fields) != 4 or fields[:2] != ["rustbox_argp_input", "T"] or int(fields[2], 16) or int(fields[3], 16) != size:
        raise ValueError("compiled object exports unexpected names")
    if digest(archive) != pinned:
        raise ValueError("archive changed during section extraction")
    return dict(archive_sha256=pinned, member=member, member_sha256=digest(old),
                text_sha256=digest(before), text_bytes=size), isolated


def layout_probe(stage):
    # The probe supplies only the layout query. The lookup must come from the archive.
    (stage / "layout.rs").write_bytes(layout(MODULE.read_bytes()))
    (stage / "lookup.rs").write_text("")
    copyfile(FIXTURE / "probe.rs", stage / "probe.rs")
    probe = stage / "layout.a"
    subprocess.run(["rustc", "+1.99.0", "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                    "-C", "panic=abort", stage / "probe.rs", "-o", probe], check=True)
    return probe


def compare_text(stage, isolated, probe):
    build = Path("/rustbox-inetutils/oracle-gcc")
    exe = stage / "compare"
    subprocess.run(["gcc", "-O2", "-DHAVE_CONFIG_H", "-ffunction-sections", "-fdata-sections", "-I" + str(build / "lib"),
                    "-I" + str(SOURCE.parent), "-I" + str(build), FIXTURE / "compare.c", isolated, probe,
                    build / "lib/libgnu.a", "-Wl,--gc-sections", "-ldl", "-lpthread", "-lm", "-o", exe], check=True)
    for command in ([exe], ["valgrind", "--quiet", "--error-exitcode=121", exe]):
        if int(subprocess.check_output(command)) != CASES:
            raise ValueError("incomplete linked group lookup comparison")
    return dict(executable_sha256=digest(exe), cases=CASES, memcheck=CASES)


def compare(archives):
    oracle = checked_lookup()
    inputs, profiles = {}, {}
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        probe = layout_probe(stage)
        for archive in archives:
            name = archive.name
            if name in inputs:
                raise ValueError(f"repeated archive name {name}")
            record, obj = section_input(archive, stage)
            inputs[name] = record
            code = record["text_sha256"]
            if code not in profiles:
                profiles[code] = compare_text(stage, obj, probe)
    return dict(archives=inputs, code_profiles=profiles, canonical_sha256=CANONICAL,
                source_oracle_sha256=oracle, comparisons=CASES * len(profiles))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("archives", type=Path, nargs="+")
    args = cli.parse_args()
    write_result(args.output, compare(args.archives))
