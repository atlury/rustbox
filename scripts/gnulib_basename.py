"""Replace generated GNU Linux basename pointer walks on reviewed compiler inputs."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import re

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from test_gnulib_basename import CASES, FIXTURE, HELPER, PACKAGES, inputs
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

GENERATED = {
    "last_component": {"9bffbac60483ae84ab1a4fcc23b3ab6bd94c8f1d9bc5fe27560222a95aae89f2",
                       "5b6989d8112a09691e2fca281ce25329b80977d87e1c3c2f9c6ba8a5cc1f19c4"},
    "base_len": {"b9fc36d3834c3250f18b219bc9b5a9727cdc45b9cc3cd715511bc4ab2c8f3a75",
                 "f988008b989ac0bb1fbcc91dae53f801d0276caa24c57d5a65a9b96556138ac2"},
}


def checked_oracle(path):
    oracle = read(path)
    profiles = {r + "/" + c for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    if (set(oracle["packages"]) != set(PACKAGES) or oracle["helper_sha256"] != digest(HELPER)
            or oracle["fixture_sha256"] != digest(FIXTURE)):
        raise ValueError("canonical GNU path coverage or bounded implementations changed")
    used = set()
    for package, row in oracle["packages"].items():
        if set(row["profiles"]) != profiles or row != dict(**inputs(package)[2], profiles=row["profiles"]):
            raise ValueError(f"GNU path code or compiler coverage differs for {package}")
        used.update(row["profiles"].values())
    if used != set(oracle["executables"]) or any(r != dict(cases=CASES, memcheck=CASES) for r in oracle["executables"].values()):
        raise ValueError("incomplete GNU path comparison")
    return digest(path)


@lru_cache(maxsize=8)
def replacements(data):
    return {fn: data[a:b] for fn, a, b, *_ in functions(data) if fn in GENERATED}


def substitute(crate, sources):
    helpers = replacements(HELPER.read_bytes())
    if helpers.keys() != GENERATED.keys():
        raise ValueError("incomplete bounded GNU path functions")
    edits, modules = {}, {}
    for name, expected in sources.items():
        if Path(name).name != "basename_lgpl.rs":
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != expected:
            raise ValueError("GNU path compiler source changed")
        found = {fn: (a, b, sha256(data[a:b]).hexdigest()) for fn, a, b, *_ in functions(data) if fn in GENERATED}
        if not all(fn in found and found[fn][2] in known for fn, known in GENERATED.items()):
            continue
        for symbol, value in (("DOUBLE_SLASH_IS_DISTINCT_ROOT", 0), ("FILE_SYSTEM_DRIVE_PREFIX_CAN_BE_RELATIVE", 0),
                              ("true_0", 1), ("false_0", 0)):
            pattern = rf"(?m)^pub const {symbol}: ::core::ffi::c_int = {value}\s+as ::core::ffi::c_int;"
            if not re.search(pattern.encode(), data):
                raise ValueError(f"unrecognized GNU Linux path semantics for {symbol} in {name}")
        patched = data
        facts = {}
        for fn, (a, b, source_hash) in sorted(found.items(), key=lambda entry: entry[1][0], reverse=True):
            body = helpers[fn]
            padding = data[a:b].count(b"\n") - body.count(b"\n")
            if padding < 0:
                raise ValueError(f"bounded {fn} exceeds its generated extent")
            patched = patched[:a] + body + b"\n" * padding + patched[b:]
            facts[fn] = dict(generated_sha256=source_hash, helper_sha256=sha256(body).hexdigest())
        gain = len(POINTER.findall(data)) - len(POINTER.findall(patched))
        if gain != 3:
            raise ValueError("unexpected GNU path type count")
        edits[name] = patched
        modules[name] = facts
    return edits, dict(modules=modules, raw_pointer_types_removed=3 * len(modules))


@census_scanners()
def rank(control, selection):
    from build_ffi_cohort import BASENAME, NoReduction, build
    selected = read(selection)
    if digest(control) != selected["parent_link_sha256"]:
        raise ValueError("GNU path selection belongs to a different release")
    rows = {}
    for key in read(control)["source_library_sha256"]:
        if Path(key).parts[2] not in PACKAGES:
            continue
        try:
            row = build(control, key, selected["archives"].get(key, {}).get("pilot"), [BASENAME])
        except NoReduction:
            continue
        rows[key] = row["ffi_passes"][BASENAME]
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=rows,
                raw_pointer_types_removed=sum(r["facts"]["raw_pointer_types_removed"] for r in rows.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
