#!/usr/bin/env python3
"""Check two private Less conversion wrappers against the exact final Linux executable."""
# SPDX-License-Identifier: BSD-2-Clause OR GPL-3.0-or-later
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import namespace_less_library
from preview_cargo_multicall import preview
from preview_less_message_catalog import commands
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import read, write_result

MODULE = "src/output.rs"
FUNCTIONS = {
    "lstrtopos": "19902d1b3efd031f95b66c92d9eef1e1bd6429cae8bd2185ab12d90da8e1129e",
    "lstrtoul": "2e5ec633b9d644ae2cfc67cbc05a5856b2665aa3b6d91c5b5f6dd9c5e5137f3e",
}
IDENTIFIER = re.compile(rb"\b(?:lstrtopos|lstrtoul)\b")
MARKER = ".rustbox-less-unused"
RECIPE = ".rustbox-less-unused-parent.json"


def transform(crate, sources, parent):
    def original(module):
        return (crate / module).read_bytes()

    replacements = replay_selected_modules(sources, original, parent)
    def selected(module):
        return replacements[module] if module in replacements else original(module)

    uses = Counter(name.decode() for module in sources for name in IDENTIFIER.findall(selected(module)))
    if uses != dict.fromkeys(FUNCTIONS, 1):
        raise ValueError("expected the two wrapper declarations to be their only source references")
    data = selected(MODULE)
    checksum = sha256(data).hexdigest()
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        (stage / checksum).write_bytes(data)
        result = subprocess.check_output([syntax_tool("pointer-functions"), stage], input=json.dumps([checksum]).encode())
        rows = [row for row in json.loads(result)[checksum] if row[0] in FUNCTIONS]
    if sorted(row[0] for row in rows) != sorted(FUNCTIONS):
        raise ValueError("missing Less conversion wrapper syntax")
    for name, lo, hi, pointers, _, _ in sorted(rows, key=lambda r:r[1], reverse=True):
        function = data[lo:hi]
        if sha256(function).hexdigest() != FUNCTIONS[name] or pointers != 5 or len(POINTER.findall(function)) != pointers:
            raise ValueError(f"unexpected definition for {name}")
        data = data[:lo] + b"\n" * function.count(b"\n") + data[hi:]
    replacements[MODULE] = data
    total = sum(len(POINTER.findall(original(m))) - len(POINTER.findall(v)) for m,v in replacements.items())
    if total != parent["raw_pointer_types_removed"] + 10:
        raise ValueError("Less source delta differs after replay")
    return replacements, dict(wrapper_parent=parent, discarded_private_wrappers=FUNCTIONS, raw_pointer_types_removed=total)


def build(control, selection, output):
    release = read(control)
    manifest = read(selection)
    key, = [k for k in release["source_library_sha256"] if Path(k).name == "libless_710_normalized_audit.a"]
    parent = manifest["archives"][key]["pilot"]
    if (manifest["parent_link_sha256"] != digest(control) or parent["archive"] != key
            or parent["candidate_sha256"] != parent["control_sha256"] or parent["control_sha256"] != release["source_library_sha256"][key]
            or not set(FUNCTIONS).issubset(release["less_namespaced_symbols"])):
        raise ValueError("expected the ranked Less archive on its original linker bytes")
    build_parent(control, key, parent, output)


def build_parent(control, key, parent, output):
    release = read(control)
    if (Path(key).name != "libless_710_normalized_audit.a" or parent["archive"] != key
            or parent["control_sha256"] != parent["candidate_sha256"] or parent["control_sha256"] != release["source_library_sha256"][key]
            or not set(FUNCTIONS).issubset(release["less_namespaced_symbols"])):
        raise ValueError("expected the original Less archive and private namespace")
    expected = replay(control, key, transform=lambda c,s: transform(c,s,parent))
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "archive"
        stage_selected_archive(control, stage, key, MARKER, Path(__file__).name,
                               prepare_crate=lambda c: write_result(c / RECIPE, parent), linux_scratch=True)
        if read(stage / "pilot.json") != dict(expected, candidate_sha256=digest(stage / Path(key).name)):
            raise ValueError("host replay differs from cold Linux build")
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)


def qualified_namespace(receipt):
    source = receipt
    while source and "discarded_private_wrappers" not in source:
        source = source.get("ffi_parent") or source.get("closed_inline_parent") or source.get("foreign_declaration_parent")
    if source is None:
        from preview_less_message_catalog import namespaced
        return namespaced
    if source["discarded_private_wrappers"] != FUNCTIONS:
        raise ValueError("unexpected removed Less wrappers")
    sha = receipt["candidate_sha256"]
    def namespace(path, residues, release, stage):
        archive, symbols = namespace_less_library(path, stage)
        expected = release["less_namespaced_symbols"]
        if digest(path) == sha:
            expected = sorted(set(expected) - FUNCTIONS.keys())
        if residues or symbols != expected:
            raise ValueError("Less public or private ABI changed beyond the two approved wrappers")
        return archive, []
    return namespace


def verify(control, log, pilot, output):
    receipt = read(pilot / "pilot.json")
    key = Path(receipt["archive"])
    sha = receipt["candidate_sha256"]
    if (key.name != "libless_710_normalized_audit.a" or receipt["discarded_private_wrappers"] != FUNCTIONS
            or sha == receipt["control_sha256"] or digest(pilot / key.name) != sha):
        raise ValueError("unexpected Less candidate or removal")
    namespace = qualified_namespace(receipt)
    def exercise(elf, stage):
        names = {line.split()[0] for line in subprocess.check_output(["nm", "--defined-only", "--format=posix", elf]).splitlines() if line.split()}
        for name in FUNCTIONS:
            if name.encode() in names or ("rustbox_less_private_" + name).encode() in names:
                raise ValueError("unused Less helper linked into executable")
        return commands(elf, stage)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "linked"
        preview(control, log, pilot, stage, receipt, namespace, exercise)
        command_receipt(control, pilot, stage)
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)


def command_receipt(control, pilot, linked):
    row = read(pilot / "pilot.json")
    comparison = read(linked / "comparison.json")
    release = read(control)
    parent, candidate = comparison["parent"], comparison["candidate"]
    if (comparison["parent_link_report_sha256"] != digest(control) or parent["sha256"] != release["binary"]["sha256"]
            or candidate["sha256"] != digest(linked/"rustbox") or row["discarded_private_wrappers"] != FUNCTIONS
            or not parent["archive_sha256"] == row["control_sha256"] == release["source_library_sha256"][row["archive"]]
            or not candidate["archive_sha256"] == row["candidate_sha256"] == digest(pilot/Path(row["archive"]).name)):
        raise ValueError("Less link does not reproduce the selected control and candidate")
    tests = read(ROOT/"evidence/less-710-oracle.json")["behavior"]["differential"]["passed"]
    suites = {mode+"-"+cc:tests for mode in ("applet", "subcommand") for cc in ("gcc","clang")}
    if comparison["command_suites"] != suites or comparison["help_commands"] != 16:
        raise ValueError("missing canonical Less comparisons")
    return dict(comparison=comparison, compiler_receipt_sha256=digest(pilot/"pilot.json"),
                removed_functions=FUNCTIONS, additional_pointer_types=10, canonical_comparisons=sum(suites.values()),
                same_stripped_executable=parent["stripped_sha256"]==candidate["stripped_sha256"])


def enroll(control, previous, pilot, linked, output):
    from select_ffi_literal_batch import save_recount
    proof = command_receipt(control, pilot, linked)
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("Less source selection belongs to a different parent")
    row = read(pilot / "pilot.json")
    key = row["archive"]
    parent = row["wrapper_parent"]
    if base["archives"].get(key, {}).get("pilot") != parent:
        raise ValueError("current Less source differs from the parent used for wrapper removal")
    gain = row["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"]
    if gain != proof["additional_pointer_types"]:
        raise ValueError("Less source and executable receipts differ")
    selected = dict(base["archives"])
    selected[key] = dict(directory=str(pilot.resolve().relative_to(ROOT)), pilot=row)
    replacements = {key:dict(gain=gain, candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(pilot/"pilot.json"))}
    return save_recount(control, previous, output, base, selected, replacements,
                        dict(less_wrapper_qualification_sha256=digest(linked/"comparison.json"),
                             tested_less_executable_sha256=proof["comparison"]["candidate"]["sha256"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", type=Path)
    sub = parser.add_subparsers(dest="command")
    for name, fields in (("build", ("control","selection","output")), ("verify", ("control","log","pilot","output")),
                         ("enroll", ("control","selection","pilot","linked","output"))):
        cmd = sub.add_parser(name)
        for field in fields:
            cmd.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.mounted:
        compile_mounted_sources(args.mounted, lambda c,s: transform(c,s,read(c/RECIPE)), MARKER, allow_identical=False)
    elif args.command == "build":
        build(args.control, args.selection, args.output)
    elif args.command == "enroll":
        print(enroll(args.control, args.selection, args.pilot, args.linked, args.output)["counts"]["all"]["after"])
    elif args.command == "verify":
        verify(args.control, args.log, args.pilot, args.output)
    else:
        parser.error("supply build or verify")
