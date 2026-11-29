"""Substitute bounded argv permutation in exact compiler-selected GNU getopt implementations."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from test_gnulib_getopt_exchange import PACKAGES, canonical, replacement
from verify_c_string_sources import census_scanners, syntax_tool
from verify_unused_type_rebase import digest, read, write_result

# Hashes cover the complete parsed Rust function, including its ABI and state updates.
GENERATED = {
    "9fec25d0cb9fe8797528a6f22fbc735b4724c6539207c0b3c6eb3c5d2cd268df": "inetutils-2.8",
    "7aacc4783d48272684f97415699a7aa01ebd6b3bf5f434ebe1c0f1a02803c73e": "tar-1.35",
    "30421496c24fcae6186eae7b86d8b29bc31da43e0c95b8cc6e8e16461ea8293d": "gawk-5.4.0",
}


@lru_cache(maxsize=16)
def functions(data):
    checksum = sha256(data).hexdigest()
    with TemporaryDirectory() as tmp:
        (Path(tmp) / checksum).write_bytes(data)
        parsed = json.loads(subprocess.check_output([syntax_tool("pointer-functions"), tmp],
                                                    input=json.dumps([checksum]).encode()))
    if set(parsed) != {checksum}:
        raise ValueError("incomplete GNU getopt module scan")
    return parsed[checksum]


def substitute(crate, sources):
    edits, modules = {}, {}
    for name, expected in sources.items():
        if Path(name).name != "getopt.rs":
            continue
        original = (crate / name).read_bytes()
        if sha256(original).hexdigest() != expected:
            raise ValueError("GNU getopt source changed during selection")
        for fn, left, right, pointers, derefs, offsets in functions(original):
            if fn != "exchange":
                continue
            body = original[left:right]
            fingerprint = sha256(body).hexdigest()
            package = GENERATED.get(fingerprint)
            if not package:
                continue
            canonical(package)
            helper = replacement(package).split(b"\n", 1)[1].rstrip()
            after = functions(helper)
            if len(after) != 1 or after[0][0] != fn or after[0][3:] != [3, 5, 1]:
                raise ValueError("unexpected Rust ABI or unsafe access count in bounded getopt helper")
            padding = body.count(b"\n") - helper.count(b"\n")
            gain = len(POINTER.findall(body)) - len(POINTER.findall(helper))
            if padding < 0 or pointers != 3 + gain or gain <= 0 or (derefs, offsets) != (20, 8) or name in edits:
                raise ValueError("unexpected GNU getopt function extent or pointer census")
            edits[name] = original[:left] + helper + b"\n" * padding + original[right:]
            modules[name] = dict(package=package, generated_sha256=fingerprint,
                                 helper_sha256=sha256(replacement(package)).hexdigest(),
                                 canonical_sha256=PACKAGES[package][1], raw_pointer_types_removed=gain,
                                 dereferences_before=derefs, dereferences_after=after[0][4],
                                 pointer_offsets_before=offsets, pointer_offsets_after=after[0][5])
    return edits, dict(modules=modules, raw_pointer_types_removed=sum(v["raw_pointer_types_removed"] for v in modules.values()))


@census_scanners()
def rank(control, selection):
    from build_ffi_cohort import GETOPT_EXCHANGE, NoReduction, build
    selected = read(selection)
    if digest(control) != selected["parent_link_sha256"]:
        raise ValueError("GNU getopt inventory requires the selected compiler control")
    archives = {}
    for key in read(control)["source_library_sha256"]:
        package = Path(key).parts[2]
        if package not in PACKAGES:
            continue
        parent = selected["archives"].get(key, {}).get("pilot")
        try:
            row = build(control, key, parent, [GETOPT_EXCHANGE])
        except NoReduction:
            continue
        stage = row["ffi_passes"][GETOPT_EXCHANGE]
        if any(m["package"] != package for m in stage["facts"]["modules"].values()):
            raise ValueError("GNU getopt function came from another canonical package")
        archives[key] = stage
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=archives,
                raw_pointer_types_removed=sum(s["facts"]["raw_pointer_types_removed"] for s in archives.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
