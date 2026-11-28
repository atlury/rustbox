#!/usr/bin/env python3
"""Measure generated C exports whose out-of-line sections GNU ld discarded from the control executable."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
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


def rank(control, selection, map_file, elf, nm, *, details=None):
    release = read(control)
    if digest(elf) != release["binary"]["sha256"]:
        raise ValueError("supply the physical executable from the source compiler control")
    map_sha = digest(map_file)
    keys = release["source_library_sha256"]
    candidates, symbols, addresses = mapped_functions(map_file, nm, elf, keys)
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
        selected, pinned = inspect_selection(control, selection, collect)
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
        same = parent.get("candidate_sha256", keys[key]) == keys[key]
        isolated = {n:r for n,r in sites.items() if r["archive_identifier_uses"] == 1 and not r["unqualified_symbol_in_elf"]}
        archives[key] = dict(control_archive_bytes_match=same, functions=len(sites),
                             pointer_types=sum(r["pointer_types"] for r in sites.values()),
                             isolated_functions=len(isolated), isolated_pointer_types=sum(r["pointer_types"] for r in isolated.values()))
        if isolated:
            isolated_rows[key] = isolated
    if map_sha != digest(map_file) or release["binary"]["sha256"] != digest(elf):
        raise ValueError("control map or executable changed during the scan")
    if details:
        write_result(details, isolated_rows)
    totals = {label:sum(row["isolated_pointer_types"] for row in archives.values() if row["control_archive_bytes_match"] == same)
              for label,same in (("archive_bytes_match",True),("different_archive_bytes",False))}
    return dict(control_sha256=digest(control), compiler_selection_sha256=pinned, compiler_pointer_types=selected["counts"]["all"]["after"],
                map_sha256=map_sha, elf_sha256=release["binary"]["sha256"], confirmed_symbol_addresses=addresses,
                scanner_sha256=digest(ROOT/"tools/private-inlines/src/bin/pointer-functions.rs"), archives=archives,
                isolated_pointer_types=totals)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "selection", "map", "elf", "output"):
        cli.add_argument(arg, type=Path)
    cli.add_argument("--nm", default="nm", help="GNU nm or llvm-nm with ELF support")
    cli.add_argument("--details", type=Path, help="write per-function source hashes and lexical counts")
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection, args.map, args.elf, args.nm, details=args.details))
