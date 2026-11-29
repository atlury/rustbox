#!/usr/bin/env python3
"""Measure generated C exports whose out-of-line sections GNU ld discarded from the control executable."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter, defaultdict
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import ROOT, digest, read, write_result

SYMBOL = rb"[A-Za-z_][A-Za-z_0-9]*"
SECTION = re.compile(rb"^ \.text\.([^\s]+)(?:\s+(.*))?$")
MEMBER = re.compile(rb"^\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+([^\s]+\.a)\(([^()]+)\)\s*$")
ADDRESS = re.compile(rb"^\s+(0x[0-9a-f]+)\s+(" + SYMBOL + rb")$")
WORD = re.compile(SYMBOL)


def mapped_functions(map_file, nm, elf, releases):
    names, addresses = set(), defaultdict(set)
    for line in subprocess.check_output([nm, "--defined-only", "--format=posix", elf]).splitlines():
        cells = line.split()
        if len(cells) >= 3 and WORD.fullmatch(cells[0]):
            names.add(cells[0])
            if cells[1] in (b"t", b"T", b"w", b"W"):
                addresses[cells[0]].add(int(cells[2], 16))
    by_name = defaultdict(list)
    for key in releases:
        if key.endswith(".a"):
            by_name[Path(key).name.encode()].append(key)
    discarded, kept = defaultdict(set), defaultdict(set)
    phase, current = None, None
    matched = set()
    with map_file.open("rb") as stream:
        for line in stream:
            line = line.rstrip()
            if line in (b"Discarded input sections", b"Memory Configuration", b"Linker script and memory map"):
                phase = {b"Discarded input sections": "discarded", b"Linker script and memory map": "retained"}.get(line)
                current = None
                continue
            if not phase:
                continue
            if phase == "retained" and (symbol := ADDRESS.fullmatch(line)) and symbol[2] in addresses:
                address = int(symbol[1], 16)
                if address not in addresses[symbol[2]]:
                    raise ValueError(f"link-map symbol address differs from the control ELF for {symbol[2]!r}")
                matched.add((symbol[2], address))
            section = SECTION.fullmatch(line)
            if section:
                current = section[1]
                if not section[2]:
                    continue
                line = section[2]
            if current is None:
                continue
            owner = MEMBER.fullmatch(line)
            if owner and int(owner[2], 16) and bool(int(owner[1], 16)) == (phase == "retained"):
                archive = re.sub(rb"^\.rustbox-namespaced-\d+-", b"", owner[3].rsplit(b"/", 1)[-1])
                keys = by_name.get(archive, [])
                if len(keys) == 1:
                    if phase == "discarded" and owner[4].endswith(b".rcgu.o") and WORD.fullmatch(current):
                        discarded[keys[0]].add(current)
                    elif phase == "retained":
                        # Keep possible cold, hot and compiler-generated clones as live.
                        stem = re.sub(rb"^(?:(?:hot|unlikely|startup|exit)\.)+", b"", current).split(b".", 1)[0]
                        kept[keys[0]].add(stem)
            current = None
    if not matched or not discarded or not kept:
        raise ValueError("missing retained symbol addresses or archive sections in the GNU linker map")
    return {k: v - kept[k] for k,v in discarded.items()}, names, len(matched)


def private_engine_exports(isolated, selected, release, physical, symbols, packages=()):
    """Retain only internal per-engine functions absent under both linker spellings."""
    engines = {}
    from private_export_groups import private_namespace
    for key, entries in isolated.items():
        namespace = private_namespace(release, key, packages)
        if namespace is None:
            continue
        family, engine, prefix, exports = namespace
        row = selected["archives"].get(key, {}).get("pilot", {})
        if packages and not row:
            continue
        sha = row.get("candidate_sha256", release["source_library_sha256"][key])
        if not exports or physical[key] != sha:
            continue
        private = set(exports)
        names = {name: facts for name,facts in entries.items() if name in private
                 and name.encode() not in symbols and (prefix+name).encode() not in symbols
                 and facts["archive_identifier_uses"] == 1 and not facts["unqualified_symbol_in_elf"]}
        if names:
            engines[key] = dict(family=family, engine=engine, namespace_prefix=prefix, archive_sha256=sha,
                                functions=names, pointer_types=sum(f["pointer_types"] for f in names.values()))
    return engines


def tested_map(control, group, archive, elf, destination):
    from qualify_projected_archives import checked_executable

    selection, evidence = group / "selection.json", group / "verified.json"
    proof_bytes = evidence.read_bytes()
    proof_hash = sha256(proof_bytes).hexdigest()
    proof = json.loads(proof_bytes)
    inputs, commands = checked_executable(control, selection, evidence, elf)
    release = read(control)
    physical = dict(release["source_library_sha256"])
    for key, row in inputs.items():
        if physical.get(key) != row["pilot"]["control_sha256"]:
            raise ValueError(f"archive {key} does not belong to the control")
        physical[key] = row["pilot"]["candidate_sha256"]
    receipt = proof["link"]["candidate_link_map"]
    if digest(archive) != receipt["gzip_sha256"]:
        raise ValueError("compressed link map differs from the tested link receipt")
    with gzip.open(archive, "rb") as src, destination.open("xb") as out:
        shutil.copyfileobj(src, out)
    if digest(destination) != receipt["sha256"] or digest(evidence) != proof_hash:
        raise ValueError("raw link map or command evidence differs")
    return physical, commands["binary_sha256"], proof_hash, proof["selection_sha256"]


def rank(control, selection, map_file, elf, nm, *, details=None, tested_group=None, private_engines=None, private_groups=None, packages=(), compiler_inputs=inspect_selection):
    release = read(control)
    if tested_group is not None:
        with TemporaryDirectory() as tmp:
            raw = Path(tmp) / "link.map"
            keys, elf_sha, proof, selection_sha = tested_map(control, tested_group, map_file, elf, raw)
            result = rank_map(control, selection, raw, elf, nm, details, keys, elf_sha, private_engines, private_groups, packages, compiler_inputs)
            result["tested_group_evidence_sha256"] = proof
            result["physical_selection_sha256"] = selection_sha
            return result
    return rank_map(control, selection, map_file, elf, nm, details,
                    release["source_library_sha256"], release["binary"]["sha256"], private_engines, private_groups, packages, compiler_inputs)


def rank_map(control, selection, map_file, elf, nm, details, keys, elf_sha, private_engines, private_groups, packages=(), compiler_inputs=inspect_selection):
    original = read(control)["source_library_sha256"]
    if digest(elf) != elf_sha:
        raise ValueError("supply the physical executable for this map")
    map_sha = digest(map_file)
    candidates, symbols, addresses = mapped_functions(map_file, nm, elf, keys)
    if packages:
        from private_export_groups import PACKAGE_ARCHIVES
        if set(packages) - PACKAGE_ARCHIVES.keys():
            raise ValueError("unknown private package archive")
        candidates = {k: v for k, v in candidates.items() if Path(k).parts[2] in packages}
    references, uses, found = defaultdict(Counter), defaultdict(list), defaultdict(dict)
    ambiguous = set()
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        def collect(archive, module, checksum, data):
            key = str(archive)
            wanted = candidates.get(key)
            if not wanted:
                return
            names = Counter(name for name in WORD.findall(data) if name in wanted)
            references[key].update(names)
            if names and b'extern "C" fn' in data:
                h = checksum.hex()
                if h not in uses:
                    (root / h).write_bytes(data)
                uses[h].append((key,str(module)))
        selected, pinned = compiler_inputs(control, selection, collect)
        groups = None
        if private_groups:
            from private_export_groups import PrivateGroups
            groups = PrivateGroups(read(control), keys, selected, symbols, candidates, packages)
        scanner = syntax_tool("pointer-functions")
        hashes = sorted(uses)
        for offset in range(0,len(hashes),32):
            chunk = hashes[offset:offset+32]
            rows = json.loads(subprocess.check_output([scanner, root], input=json.dumps(chunk).encode()))
            if set(rows) != set(chunk):
                raise ValueError("incomplete Rust source scan")
            for h, functions in rows.items():
                data = (root / h).read_bytes()
                for name, a, b, count, _, _ in functions:
                    body = data[a:b]
                    attrs = body.partition(b'extern "C" fn')[0]
                    if not (b"#[no_mangle]" in attrs or b"#[unsafe(no_mangle)]" in attrs):
                        continue
                    identifier = name.encode()
                    for key, module in uses[h]:
                        if identifier not in candidates[key]:
                            continue
                        if groups is not None:
                            groups.observe(key, module, identifier, body, count, WORD)
                        if name in found[key]:
                            ambiguous.add((key,name))
                        found[key][name] = dict(module=module, pointer_types=count, source_sha256=h,
                            function_sha256=sha256(body).hexdigest(), archive_identifier_uses=references[key][identifier],
                            unqualified_symbol_in_elf=identifier in symbols)
    for key, name in ambiguous:
        found[key].pop(name, None)
    archives, isolated_rows = {}, {}
    for key, sites in sorted(found.items()):
        if not sites:
            continue
        parent = selected["archives"].get(key, {}).get("pilot", {})
        same = parent.get("candidate_sha256", original[key]) == keys[key]
        isolated = {n:r for n,r in sites.items() if r["archive_identifier_uses"] == 1 and not r["unqualified_symbol_in_elf"]}
        archives[key] = dict(control_archive_bytes_match=same, functions=len(sites),
                             pointer_types=sum(r["pointer_types"] for r in sites.values()),
                             isolated_functions=len(isolated), isolated_pointer_types=sum(r["pointer_types"] for r in isolated.values()))
        if isolated:
            isolated_rows[key] = isolated
    if map_sha != digest(map_file) or elf_sha != digest(elf):
        raise ValueError("control map or executable changed during the scan")
    if private_groups:
        rows = groups.finish(references)
        write_result(private_groups, dict(control_sha256=digest(control), selection_sha256=pinned, elf_sha256=elf_sha,
                     map_sha256=map_sha, confirmed_symbol_addresses=addresses, archives=rows,
                     pointer_types=sum(r["pointer_types"] for r in rows.values()),
                     additional_to_isolated=sum(r["additional_to_isolated"] for r in rows.values())))
    if details:
        write_result(details, isolated_rows)
    if private_engines:
        engines = private_engine_exports(isolated_rows, selected, read(control), keys, symbols, packages)
        write_result(private_engines, dict(control_sha256=digest(control), selection_sha256=pinned, elf_sha256=elf_sha,
                                           map_sha256=map_sha, confirmed_symbol_addresses=addresses, archives=engines,
                                           pointer_types=sum(r["pointer_types"] for r in engines.values())))
    totals = {label:sum(row["isolated_pointer_types"] for row in archives.values() if row["control_archive_bytes_match"] == same)
              for label,same in (("archive_bytes_match",True),("different_archive_bytes",False))}
    return dict(control_sha256=digest(control), compiler_selection_sha256=pinned, compiler_pointer_types=selected["counts"]["all"]["after"],
                map_sha256=map_sha, elf_sha256=elf_sha, confirmed_symbol_addresses=addresses,
                scanner_sha256=digest(ROOT/"tools/private-inlines/src/bin/pointer-functions.rs"), archives=archives,
                isolated_pointer_types=totals)


def export_package_inventory(ranking, closed_groups, selection, tested_group, output):
    """Bind the source replay and private group inventory to the physical command evidence."""
    result, groups, selected = read(ranking), read(closed_groups), read(selection)
    tested_sha = digest(tested_group / "verified.json")
    physical_sha = digest(tested_group / "selection.json")
    if (result.get("tested_group_evidence_sha256") != tested_sha or result.get("physical_selection_sha256") != physical_sha
            or groups["selection_sha256"] != digest(selection) or result["compiler_selection_sha256"] != digest(selection)
            or any(result[k] != groups[k] for k in ("control_sha256", "map_sha256", "elf_sha256", "confirmed_symbol_addresses"))):
        raise ValueError("private group ranking and physical selection do not agree")
    for key, row in groups["archives"].items():
        compiler = selected["archives"][key]["pilot"]
        if compiler["candidate_sha256"] != row["archive_sha256"]:
            raise ValueError("private package source belongs to a different linked archive")
        row["compiler_sources_sha256"] = compiler["candidate_sources_sha256"]
    groups.update(tested_group_sha256=tested_sha, link_selection_sha256=physical_sha, complete_ranking_sha256=digest(ranking))
    write_result(output, groups)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "selection", "map", "elf", "output"):
        cli.add_argument(arg, type=Path)
    cli.add_argument("--nm", default="nm", help="GNU nm or llvm-nm with ELF support")
    cli.add_argument("--details", type=Path, help="write per-function source hashes and lexical counts")
    cli.add_argument("--tested-group", type=Path, help="directory with verified.json and selection.json for the input ELF and compressed map")
    cli.add_argument("--private-engines", type=Path, help="write source nominations from matching private per-engine namespaces")
    cli.add_argument("--package", dest="packages", action="append", default=[], help="restrict the scan to a supported package-wide private archive")
    cli.add_argument("--private-groups", type=Path, help="measure closed groups of private discarded definitions")
    cli.add_argument("--package-inventory", type=Path, help="write package-removal inputs bound to the tested link")
    args = cli.parse_args()
    if args.package_inventory and not (args.packages and args.private_groups and args.tested_group):
        cli.error("--package-inventory requires --package, --private-groups and --tested-group")
    write_result(args.output, rank(args.control, args.selection, args.map, args.elf, args.nm, details=args.details, tested_group=args.tested_group, private_engines=args.private_engines, private_groups=args.private_groups, packages=args.packages))
    if args.package_inventory:
        export_package_inventory(args.output, args.private_groups, args.selection, args.tested_group, args.package_inventory)
