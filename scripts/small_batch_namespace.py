"""Shared C symbol scans and archive namespace rewrites for the production linker."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess


def batch_c_symbols(library: Path) -> set[str]:
    strong_types = {"B", "C", "D", "G", "R", "S", "T"}
    output = subprocess.run(
        ["nm", "-g", "--defined-only", str(library)],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    ).stdout
    symbols: set[str] = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[-2] not in strong_types:
            continue
        symbol = fields[-1]
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", symbol):
            symbols.add(symbol)
    return symbols


def namespace_batch_archive(index: int, library: Path, selected: list[str], build: Path, *, expected_sha256=None) -> Path:
    if not selected:
        return library
    prefix = f"rustbox_batch_{index:02d}_"
    output = build / "src" / f".rustbox-namespaced-{index:02d}-{library.name}"
    mapping = build / "src" / f".rustbox-namespaced-{index:02d}.map"
    shutil.copy2(library, output)
    if expected_sha256 is not None and sha256(output.read_bytes()).hexdigest() != expected_sha256:
        raise ValueError(f"staged compiler archive differs from its receipt: {library}")
    mapping.write_text(
        "".join(f"{symbol} {prefix}{symbol}\n" for symbol in selected),
        encoding="utf-8",
    )
    subprocess.run(["objcopy", "--redefine-syms", str(mapping), str(output)], check=True)
    return output
