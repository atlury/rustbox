#!/usr/bin/env python3
"""Inspect pointer-bearing Rust blocks under literal false C2Rust guards in a pinned build."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import ROOT, digest, read, write_result

SCANNER = ROOT / "tools/private-inlines/src/bin/dead-pointer-blocks.rs"


def candidate(data):
    return b"0 != 0" in data and POINTER.search(data) is not None


def analyze(folder, hashes):
    exe = syntax_tool("dead-pointer-blocks")
    for at in range(0, len(hashes), 24):
        chunk = hashes[at:at + 24]
        rows = json.loads(subprocess.check_output([exe, folder], input=json.dumps(chunk).encode()))
        if set(rows) != set(chunk):
            raise ValueError("incomplete constant-branch syntax inventory")
        yield from rows.items()


def remove_bodies(data, spans):
    position = 0
    pieces = []
    count = 0
    for start, end, pointers in spans:
        body = data[start:end]
        if (not position <= start < end < len(data) or data[start-1:start] != b"{" or data[end:end+1] != b"}"
                or pointers <= 0 or len(POINTER.findall(body)) != pointers):
            raise ValueError("dead branch coordinates or parsed pointer count differ")
        pieces.extend((data[position:start], bytes(byte if byte in (10, 13) else 32 for byte in body)))
        position = end
        count += pointers
    pieces.append(data[position:])
    result = b"".join(pieces)
    if len(result) != len(data) or len(POINTER.findall(data)) - len(POINTER.findall(result)) != count:
        raise ValueError("dead branch compiler-source delta differs")
    return result, count


def substitute(crate, sources):
    changes, records = {}, {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        modules = defaultdict(list)
        for module, key in sources.items():
            data = (crate / module).read_bytes()
            if sha256(data).hexdigest() != key:
                raise ValueError(f"dead branch compiler input changed for {module}")
            if candidate(data):
                if key not in modules:
                    (folder / key).write_bytes(data)
                modules[key].append(module)
        for key, spans in analyze(folder, sorted(modules)):
            if spans:
                result, count = remove_bodies((folder / key).read_bytes(), spans)
                for module in modules[key]:
                    changes[module] = result
                    records[module] = dict(source_sha256=key, candidate_sha256=sha256(result).hexdigest(),
                                           blocks=len(spans), pointer_types=count)
    return changes, dict(modules=records, scanner_sha256=digest(SCANNER),
                         raw_pointer_types_removed=sum(r["pointer_types"] for r in records.values()))


def rank(control, selection):
    modules = defaultdict(list)
    archives = {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        def collect(archive, module, checksum, data):
            if not candidate(data) or archive.suffix != ".a":
                return
            key = checksum.hex()
            if key not in modules:
                (folder / key).write_bytes(data)
            modules[key].append((str(archive), str(module)))
        selected, pin = inspect_selection(control, selection, collect)
        for key, spans in analyze(folder, sorted(modules)):
            if not spans:
                continue
            data = (folder / key).read_bytes()
            result, count = remove_bodies(data, spans)
            for archive, module in modules[key]:
                rows = archives.setdefault(archive, {})
                if module in rows:
                    raise ValueError(f"duplicate compiler module {module} in {archive}")
                rows[module] = dict(source_sha256=key, candidate_sha256=sha256(result).hexdigest(),
                                    blocks=len(spans), pointer_types=count)
    return dict(compiler_selection_sha256=pin, control_sha256=digest(control), scanner_sha256=digest(SCANNER),
                compiler_pointer_types=selected["counts"]["all"]["after"], archives=archives,
                candidate_pointer_types=sum(row["pointer_types"] for rows in archives.values() for row in rows.values()),
                candidate_blocks=sum(row["blocks"] for rows in archives.values() for row in rows.values()))


def enroll(control, previous, ranking, folders, output):
    from build_ffi_cohort import DEAD_BLOCKS
    from qualify_ffi_cohort import namespace_available
    from select_ffi_literal_batch import save_recount

    base, rank_report = read(previous), read(ranking)
    if not digest(control) == base["parent_link_sha256"] == rank_report["control_sha256"] or rank_report["scanner_sha256"] != digest(SCANNER):
        raise ValueError("dead branch ranking belongs to another compiler control or scanner")
    selected = base["archives"].copy()
    replaced, seen = {}, set()
    for folder in folders:
        path = folder / "pilot.json"
        pilot = read(path)
        key = pilot["archive"]
        if key in seen:
            raise ValueError(f"duplicate cold archive for {key}")
        seen.add(key)
        rows = rank_report["archives"][key]
        stage = pilot["ffi_passes"][DEAD_BLOCKS]
        facts = stage["facts"]
        gain = sum(r["pointer_types"] for r in rows.values())
        parent = pilot.get("ffi_parent")
        if (pilot["ffi_order"] != [DEAD_BLOCKS] or facts["modules"] != rows or facts["scanner_sha256"] != digest(SCANNER)
                or gain <= 0 or facts["raw_pointer_types_removed"] != gain
                or gain != pilot["raw_pointer_types_removed"] - (parent or {}).get("raw_pointer_types_removed", 0)
                or (parent and stage["before"] != parent["candidate_sources_sha256"])
                or stage["after"] != pilot["candidate_sources_sha256"] or digest(folder / Path(key).name) != pilot["candidate_sha256"]):
            raise ValueError(f"compiled dead blocks differ from the independently ranked source for {key}")
        if selected.get(key, {}).get("pilot") != parent or not namespace_available(key, pilot):
            continue
        selected[key] = dict(directory=str(folder.resolve().relative_to(ROOT)), pilot=pilot)
        replaced[key] = dict(gain=gain, blocks=sum(r["blocks"] for r in rows.values()),
                             candidate_sha256=pilot["candidate_sha256"], pilot_sha256=digest(path))
    return save_recount(control, previous, output, base, selected, replaced,
                        dict(dead_block_ranking_sha256=digest(ranking), syntax_scanner_sha256=digest(SCANNER)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--ranking", type=Path, help="enroll archives matching this per-module source ranking")
    parser.add_argument("--cold-directory", type=Path, action="append", default=[])
    args = parser.parse_args()
    if bool(args.ranking) != bool(args.cold_directory):
        parser.error("supply --ranking and --cold-directory together")
    if args.ranking:
        proof = enroll(args.control, args.selection, args.ranking, args.cold_directory, args.output)
        print(proof["counts"]["all"]["after"] if proof else "no compatible cold archives")
    else:
        write_result(args.output, rank(args.control, args.selection))
