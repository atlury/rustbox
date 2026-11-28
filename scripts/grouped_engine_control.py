"""Reuse reproduced binutils outputs from the pinned read-only multicall build."""
# SPDX-License-Identifier: GPL-3.0-or-later
import json
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest

BUILD = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
REFERENCE = ROOT / "evidence/paired-engine-namespace-reuse.json"


def installed_control(release, checksum, family, *, reference=REFERENCE, build=BUILD):
    proof = json.loads(reference.read_bytes())
    if proof["compiler_control_sha256"] != checksum:
        return None
    verified = proof["engines"][family]
    symbols = release[family + "_namespaced_symbols"]

    def lookup(name, source, input_hash):
        row = verified.get(name)
        if row is None or row["input_sha256"] != input_hash:
            return None
        if source.name != f"lib{name}_audit.a" or row["symbols"] != len(symbols[name]):
            raise ValueError(f"{family}/{name} control name or symbol inventory changed")
        slot = Path("src/.rustbox-" + family) / name / source.name
        actual = build/slot
        if digest(actual) != row["linked_archive_sha256"]:
            raise ValueError(f"{family}/{name} installed namespace archive changed")
        return slot, actual, symbols[name]

    return lookup
