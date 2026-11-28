#!/usr/bin/env python3
"""Record the Linux ELF interpreter and direct shared-library dependencies without running the binary."""
# SPDX-License-Identifier: 0BSD
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


def inspect(elf):
    with elf.open("rb") as stream:
        header = stream.read(64)
    if (header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[16:18], "little") not in (2, 3)
            or not int.from_bytes(header[24:32], "little")):
        raise ValueError("expected a little-endian ELF64 executable with a nonzero entry point")
    raw = subprocess.check_output(["readelf", "-W", "-l", "-d", elf], text=True, env={"LC_ALL":"C", "PATH":"/usr/bin:/bin"})
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", raw)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", raw)
    if (len(interpreters) != len(re.findall(r"^\s*INTERP\s", raw, re.M)) or len(interpreters) > 1
            or len(needed) != raw.count("(NEEDED)") or len(set(needed)) != len(needed)):
        raise ValueError("unrecognized GNU readelf program or dynamic headers")
    return dict(interpreter=interpreters[0] if interpreters else None, direct_needed=sorted(needed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    print(json.dumps(dict(elf_sha256=sha256(args.elf.read_bytes()).hexdigest(), **inspect(args.elf)),
                     sort_keys=True, indent=2))
