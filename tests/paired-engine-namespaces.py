#!/usr/bin/env python3
"""Compare an incremental namespace rewrite with a fresh binutils run for both engine families."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import namespace_e2fsprogs_programs, namespace_iproute2_programs
from preview_cargo_multicall import engine_mapper
from grouped_engine_control import installed_control
from verify_unused_type_rebase import read, write_result

FAMILIES = {"iproute2": (namespace_iproute2_programs, ("arpd", "dcb")),
            "e2fsprogs": (namespace_e2fsprogs_programs, ("lsattr", "chattr"))}


def fixture(root, family, namespace, names):
    def inputs(label, values):
        dest = root / label
        dest.mkdir()
        libraries = {}
        for name, value in zip(names, values):
            output = dest / ("lib" + name + "_audit.a")
            source = f"int shared(void) {{ return {value}; }}\nint rustbox_{family}_{name}_main(void) {{ return shared(); }}\n"
            subprocess.run(["cc", "-x", "c", "-c", "-o", dest / "input.o", "-"], input=source.encode(), check=True)
            subprocess.run(["ar", "rcsD", output, dest / "input.o"], check=True)
            libraries[name] = output
        return libraries

    calls = []
    def traced(libraries, stage, *, programs):
        calls.append(list(programs))
        return namespace(libraries, stage, programs=programs)
    paired = engine_mapper(traced)
    parent = inputs("original", [1, 2])
    candidate = inputs("updated", [1, 3])
    controls, _ = paired("parent", parent, root / "control")
    changed, symbols = paired("candidate", candidate, root / "candidate")
    fresh, reference = namespace(candidate, root / "fresh", programs=names)
    assert calls == [list(names), [names[1]]]
    assert symbols == reference == dict.fromkeys(names, ["shared"])
    assert all(digest(changed[n]) == digest(fresh[n]) for n in names)
    assert changed[names[0]].samefile(controls[names[0]])
    assert not changed[names[1]].samefile(controls[names[1]])
    receipt = root / "records.json"
    installed = root / "control"
    rows = {name:dict(input_sha256=digest(parent[name]),linked_archive_sha256=digest(controls[name]),
                      symbols=len(reference[name])) for name in names}
    write_result(receipt, dict(compiler_control_sha256="fixture",engines={family:rows}))
    release = {family + "_namespaced_symbols":reference}
    lookup = installed_control(release, "fixture", family, reference=receipt, build=installed)
    assert installed_control(release, "different", family, reference=receipt, build=installed) is None
    seen = {}
    cached = engine_mapper(traced, installed=lookup, capture=seen)
    from_disk, original_names = cached("parent", parent, root / "cached-parent")
    assert seen == rows and original_names == reference
    updated, updated_names = cached("candidate", candidate, root / "cached-candidate")
    assert calls[-2:] == [[], [names[1]]]
    assert updated_names == reference and all(digest(updated[n]) == digest(fresh[n]) for n in names)
    assert all(from_disk[n].is_symlink() and from_disk[n].samefile(controls[n]) for n in names)
    controls[names[0]].write_bytes(b"damaged namespace")
    try:
        paired("candidate", candidate, root / "replay")
    except ValueError as exc:
        assert "verified namespace archive changed" in str(exc)
    else:
        raise AssertionError("modified control object was reused")
    try:
        cached("parent", parent, root / "tampered-input")
    except ValueError as exc:
        assert "installed namespace archive changed" in str(exc)
    else:
        raise AssertionError("damaged installed control accepted")


def production(root, family, namespace, names, release, build):
    raw = {}
    for name in names:
        basename = f"lib{name}_audit.a"
        key, = (k for k in release["source_library_sha256"] if Path(k).name == basename and Path(k).parts[2].startswith(family + "-"))
        if family == "iproute2":
            raw[name] = ROOT / key
            assert digest(raw[name]) == release["source_library_sha256"][key]
        else:
            raw[name] = build / "src/.rustbox-e2fsprogs-runtime" / name / basename
    prepare = engine_mapper(namespace)
    parent, symbols = prepare("parent", raw, root / "parent")
    candidate, second = prepare("candidate", raw, root / "candidate")
    result = {}
    for name in names:
        installed = build / ("src/.rustbox-" + family) / name / raw[name].name
        assert candidate[name].samefile(parent[name]) and digest(candidate[name]) == digest(installed)
        assert symbols[name] == second[name] == release[family + "_namespaced_symbols"][name]
        result[name] = dict(input_sha256=digest(raw[name]), linked_archive_sha256=digest(installed), symbols=len(symbols[name]))
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--control", type=Path)
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if bool(args.control) != bool(args.output):
        cli.error("supply both the compiler control and the output")
    build = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
    with TemporaryDirectory() as tmp:
        result = {}
        for family, (namespace, names) in FAMILIES.items():
            root = Path(tmp) / family
            root.mkdir()
            fixture(root, family, namespace, names)
            if args.control:
                result[family] = production(root / "installed", family, namespace, names, read(args.control), build)
        if args.output:
            write_result(args.output, dict(compiler_control_sha256=digest(args.control), engines=result))
    print("Both engine families passed", flush=True)
