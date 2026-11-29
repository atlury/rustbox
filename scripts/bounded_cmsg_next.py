#!/usr/bin/env python3
"""Replay a bounded replacement of one exact glibc CMSG_NXTHDR translation."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import re
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER
from verify_c_string_sources import syntax_tool

NAME = "__cmsg_nxthdr"
MARKER = b'unsafe extern "C" fn __cmsg_nxthdr('
ORIGINAL = "a2caba88849ffdd3c238dca2fe8e6df35e74364f41783258684a7770c4d11bec"
HELPER = ROOT / "compat/linux/cmsg_next.rs"
REFERENCE = ROOT / "evidence/ffi-cmsg-glibc-oracle.json"


# Rust forbids a local binding with the same name as a module static.
CURRENT_STATIC = re.compile(rb"(?m)^(?:pub(?:\(crate\))?\s+)?static\s+(?:mut\s+)?current\s*:")
SCOPED_CURRENT = b"rustbox_cmsg_current"


def scoped_helper(helper, source):
    if not CURRENT_STATIC.search(source):
        return helper
    if re.search(rb"\b" + SCOPED_CURRENT + rb"\b", source):
        raise ValueError("the alternate CMSG parameter name is already used in this module")
    return re.sub(rb"\bcurrent\b", SCOPED_CURRENT, helper)


def checked_oracle(stage):
    proof = json.loads(REFERENCE.read_bytes())
    profiles = {rust + "/" + cc for rust in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang-18")}
    if (proof["helper_sha256"] != digest(HELPER) or stage["helper_sha256"] != proof["helper_sha256"]
            or stage["ancillary_iterator_sha256"] != ORIGINAL or not stage["modules"]
            or any(n != 6 for n in stage["modules"].values()) or sum(stage["modules"].values()) != stage["raw_pointer_types_removed"]
            or proof["memcheck_runs"] != len(profiles) or set(proof["compilers"]) != profiles
            or any(v != dict(length_comparisons=123975, received_headers=2) for v in proof["compilers"].values())):
        raise ValueError("ancillary-message compiler sources differ from the glibc oracle")
    result = dict(report_sha256=digest(REFERENCE), canonical_reference=REFERENCE.name)
    if scope := stage.get("scoped_parameter_modules"):
        path = ROOT / "evidence/ffi-cmsg-static-parameter-oracle.json"
        oracle = json.loads(path.read_bytes())
        replacement = sha256(scoped_helper(HELPER.read_bytes().rstrip(), b"static mut current:")).hexdigest()
        if (not scope.keys() <= stage["modules"].keys() or set(scope.values()) != {replacement}
                or oracle["scoped_helper_sha256"] != replacement or oracle["compilers"] != proof["compilers"]
                or any(oracle[k] != proof[k] for k in ("driver_sha256", "fixture_sha256", "helper_sha256", "socket_header_sha256", "libc"))
                or oracle["memcheck_runs"] != len(profiles)):
            raise ValueError("renamed CMSG lookup differs from the tested compiler input")
        result["scoped_oracle_sha256"] = digest(path)
    return result


def ranges(folder, hashes):
    keys = sorted(set(hashes))
    tool = syntax_tool("pointer-functions")
    found = {}
    for i in range(0, len(keys), 32):
        batch = keys[i:i+32]
        result = json.loads(subprocess.check_output([tool, folder], input=json.dumps(batch).encode()))
        if set(result) != set(batch):
            raise ValueError("function scan omitted a compiler input")
        for key, rows in result.items():
            data = (folder / key).read_bytes()
            if sha256(data).hexdigest() != key:
                raise ValueError("changed compiler input")
            matches = [(start, end) for name, start, end, ptrs, _, _ in rows
                       if name == NAME and ptrs == 9 and sha256(data[start:end]).hexdigest() == ORIGINAL]
            if len(matches) > 1:
                raise ValueError("ambiguous ancillary-message function")
            if matches:
                found[key] = matches[0]
    return found


def substitute(crate, sources):
    helper = HELPER.read_bytes().rstrip()
    changed, selected, counts, scoped = {}, {}, {}, {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for module, checksum in sources.items():
            data = (crate / module).read_bytes()
            if MARKER in data:
                if sha256(data).hexdigest() != checksum:
                    raise ValueError("stale source for ancillary-message lookup")
                (folder / checksum).write_bytes(data)
                selected[module] = checksum
        spans = ranges(folder, selected.values()) if selected else {}
        for module, checksum in selected.items():
            if checksum not in spans:
                continue
            data = (folder / checksum).read_bytes()
            start, end = spans[checksum]
            old = data[start:end]
            local = scoped_helper(helper, data)
            if local != helper:
                scoped[module] = sha256(local).hexdigest()
            newlines = old.count(b"\n") - local.count(b"\n")
            if newlines < 0 or len(POINTER.findall(old)) - len(POINTER.findall(helper)) != 6:
                raise ValueError("ancillary-message replacement changed its declared source footprint")
            changed[module] = data[:start] + local + b"\n" * newlines + data[end:]
            counts[module] = 6
    facts = dict(ancillary_iterator_sha256=ORIGINAL, helper_sha256=sha256(HELPER.read_bytes()).hexdigest(),
                         modules=counts, raw_pointer_types_removed=sum(counts.values()))
    if scoped:
        facts["scoped_parameter_modules"] = scoped
    return changed, facts


def rank(link, selection):
    from qualify_unused_type_batch import inspect_selection
    uses = defaultdict(list)
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        def collect(archive, module, checksum, data):
            if archive.suffix != ".a" or MARKER not in data:
                return
            key = checksum.hex()
            if key not in uses:
                (folder / key).write_bytes(data)
            uses[key].append((str(archive), str(module)))

        selected, pinned = inspect_selection(link, selection, collect)
        spans = ranges(folder, uses)
        archives = defaultdict(list)
        references = defaultdict(list)
        for key in sorted(spans):
            data = (folder / key).read_bytes()
            other_mention = data.count(NAME.encode()) > 1
            for archive, module in uses[key]:
                archives[archive].append(module)
                if other_mention:
                    references[archive].append(module)
    modules = sum(map(len, archives.values()))
    return dict(compiler_control_sha256=digest(link), compiler_selection_sha256=pinned,
                selected_raw_pointer_types=selected["counts"]["all"]["after"], translated_function_sha256=ORIGINAL,
                helper_sha256=digest(HELPER), scanner_sha256=digest(ROOT/"tools/private-inlines/src/bin/pointer-functions.rs"),
                modules=modules, candidate_pointer_types_removed=modules*6,
                archives={key: dict(modules=len(paths), candidate_pointer_types_removed=6*len(paths),
                                    modules_with_other_mentions=sorted(references[key])) for key, paths in sorted(archives.items())})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("selection", type=Path)
    args = parser.parse_args()
    print(json.dumps(rank(args.control, args.selection), indent=2, sort_keys=True))
