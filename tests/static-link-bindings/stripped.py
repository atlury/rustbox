#!/usr/bin/env python3
"""Measure the tested static ELF after stripping and exercise that file inside an empty root."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from root import smoke


def load_image(path):
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("expected a little-endian 64-bit ELF")
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    entsize, count = struct.unpack_from("<HH", data, 54)
    if entsize != 56 or phoff + entsize * count > len(data):
        raise ValueError("invalid program header table")
    # GNU strip updates the section table offset, count and string-table index.
    # Those ELF header fields can lie in the first read-only PT_LOAD segment.
    normalized = bytearray(data)
    normalized[40:48] = bytes(8)
    normalized[60:64] = bytes(4)
    loads = []
    for index in range(count):
        kind, flags, off, address, physical, size, memory, alignment = struct.unpack_from(
            "<II6Q", data, phoff + index * entsize)
        if kind == 1:
            if off + size > len(data) or size > memory:
                raise ValueError("invalid loadable segment")
            loads.append(dict(flags=flags, offset=off, address=address, physical=physical,
                              file_bytes=size, memory_bytes=memory, alignment=alignment,
                              sha256=sha256(normalized[off:off + size]).hexdigest()))
    if not any(row["flags"] & 1 and row["address"] <= entry < row["address"] + row["memory_bytes"]
               for row in loads):
        raise ValueError("entry point lies outside executable loadable segments")
    return dict(entry=entry, load_segments=loads)


def measure(control, candidate, receipt):
    proven = json.loads(receipt.read_bytes())
    original = sha256(candidate.read_bytes()).hexdigest()
    if original != proven["link"]["elf_sha256"] or original != proven["isolated_root"]["static_sha256"]:
        raise ValueError("source ELF differs from the qualified static trial")
    with TemporaryDirectory() as temp:
        elf = Path(temp) / "rustbox"
        subprocess.run(["strip", "--strip-all", "-o", elf, candidate], check=True)
        image = load_image(elf)
        if image != load_image(candidate):
            raise ValueError("stripping changed the entry point or loaded bytes")
        tests = smoke(control, elf)
        if any(tests[k] != v for k, v in proven["isolated_root"].items() if k != "static_sha256"):
            raise ValueError("stripped ELF differs on the isolated-root comparisons")
        return dict(source_sha256=original, source_bytes=candidate.stat().st_size,
                    stripped_bytes=elf.stat().st_size, stripped_sha256=tests["static_sha256"],
                    strip_version=subprocess.check_output(["strip", "--version"], text=True).splitlines()[0],
                    root=tests, **image)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "candidate", "receipt"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    print(json.dumps(measure(args.control.resolve(), args.candidate, args.receipt), sort_keys=True, indent=2))
