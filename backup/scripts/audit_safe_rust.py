#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit safe-Rust invariants, quarantined OS/ABI boundaries, and Lean4 proofs."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SAFE_DIRS = [
    ROOT / "crates" / "rustbox-core" / "src",
    ROOT / "crates" / "rustbox-applets" / "src",
    ROOT / "src",
]
SAFE_ROOTS = [
    ROOT / "crates" / "rustbox-core" / "src" / "lib.rs",
    ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs",
    ROOT / "src" / "lib.rs",
    ROOT / "src" / "main.rs",
]
BOUNDARY_DIRS = [
    ROOT / "crates" / "rustbox-sys" / "src",
    ROOT / "crates" / "rustbox-multicall-abi" / "src",
]

PTR_RE = re.compile(r"\*\s*(?:const|mut)\b")
UNSAFE_RE = re.compile(r"\bunsafe\b")


def audit_rust_sources() -> dict[str, object]:
    for root_file in SAFE_ROOTS:
        text = root_file.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in text:
            raise AssertionError(f"missing #![forbid(unsafe_code)] in {root_file}")

    safe_ptrs = 0
    safe_unsafes = 0
    safe_files = 0
    for d in SAFE_DIRS:
        for path in sorted(d.rglob("*.rs")):
            safe_files += 1
            text = path.read_text(encoding="utf-8")
            ptrs = len(PTR_RE.findall(text))
            unsafes = len(UNSAFE_RE.findall(text))
            if path in SAFE_ROOTS:
                unsafes = max(0, unsafes - 1)  # ignore `#![forbid(unsafe_code)]`
            if ptrs:
                raise AssertionError(f"raw pointer found in {path}: {ptrs}")
            if unsafes:
                raise AssertionError(f"unsafe keyword found in {path}: {unsafes}")
            safe_ptrs += ptrs
            safe_unsafes += unsafes

    sys_ptrs = 0
    sys_unsafes = 0
    sys_files = 0
    for bdir in BOUNDARY_DIRS:
        if not bdir.is_dir():
            continue
        for path in sorted(bdir.rglob("*.rs")):
            sys_files += 1
            text = path.read_text(encoding="utf-8")
            sys_ptrs += len(PTR_RE.findall(text))
            sys_unsafes += len(UNSAFE_RE.findall(text))

    proofs_dir = ROOT / "proofs"
    lean_files = 0
    for path in sorted(proofs_dir.rglob("*.lean")):
        if ".lake" in path.parts:
            continue
        lean_files += 1
        text = path.read_text(encoding="utf-8")
        if "sorry" in text:
            raise AssertionError(f"sorry found in {path}")
        if re.search(r"\baxiom\b", text):
            raise AssertionError(f"axiom found in {path}")

    return {
        "safe_crates": {
            "files": safe_files,
            "raw_pointers": safe_ptrs,
            "unsafe_tokens": safe_unsafes,
        },
        "quarantined_boundary": {
            "files": sys_files,
            "raw_pointers": sys_ptrs,
            "unsafe_tokens": sys_unsafes,
        },
        "lean_proof_files_sorry_free": lean_files,
    }


def main() -> int:
    print(json.dumps(audit_rust_sources(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
