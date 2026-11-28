#!/usr/bin/env python3
"""Replace exact generated IPRoute2 scalar attribute readers with fixed-width byte loads."""
# SPDX-License-Identifier: GPL-2.0-or-later
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER
from verify_c_string_sources import syntax_tool

TEMPLATE = ROOT / "compat/iproute2/attr_integer.rs.in"
HEADER = ROOT / "work/upstream/iproute2-7.3.0/include/libnetlink.h"
CANONICAL = "145a7a5a984b539acc2e33a79651e9f449fbb9e1c7d7a38cd0804536f333ad4d"
UAPI_HEADER = HEADER.parent / "uapi/linux/rtnetlink.h"
UAPI_SHA256 = "1ad489115675ce059c7b5dacbb99c5f8ad65aaf11fdd00f0e1f9dda393b7c22a"
ORIGINAL = {
    "rta_getattr_u8": "b0b57b1425d2c39c40076c0bb08012c1fe03ed4dac0045d45ede42f1b70ea060",
    "rta_getattr_u16": "f21df5dcfe8f31de70125cc1f4f97080c819f31491241e55ea7b167ec8f9914c",
    "rta_getattr_u32": "0f3b678405ee1aa55c2f0e06d0401197549e48d9b9221f8ccea25c3c5b1590a7",
    "rta_getattr_u64": "dccb4c3e9dd89e20822bf5449f39f6328f33f6c7a1997f8f40fa86c42ac63c6c",
}
MARKER = b'unsafe extern "C" fn rta_getattr_u'


def reader(name):
    bits = name.split("_u")[-1]
    return TEMPLATE.read_bytes().rstrip().replace(b"BITS", bits.encode()).replace(b"WIDTH", str(int(bits) // 8).encode())


def substitute(crate, sources):
    modules = {}
    originals = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for module, checksum in sources.items():
            data = (crate / module).read_bytes()
            if MARKER not in data:
                continue
            if sha256(data).hexdigest() != checksum:
                raise ValueError(f"stale IPRoute2 source {module}")
            if checksum not in originals:
                (root / checksum).write_bytes(data)
                originals[checksum] = data
            modules[module] = checksum
        rewrites = {}
        keys = sorted(originals)
        for offset in range(0, len(keys), 32):
            batch = keys[offset:offset + 32]
            rows = json.loads(subprocess.check_output([syntax_tool("pointer-functions"), root], input=json.dumps(batch).encode()))
            if set(rows) != set(batch):
                raise ValueError("missing IPRoute2 function spans")
            for key, spans in rows.items():
                data = originals[key]
                used = {}
                for name, start, end, ptrs, _, _ in sorted(spans, key=lambda r: -r[1]):
                    if name not in ORIGINAL or sha256(data[start:end]).hexdigest() != ORIGINAL[name]:
                        continue
                    old = data[start:end]
                    new = reader(name)
                    gain = ptrs - len(POINTER.findall(new))
                    padding = old.count(b"\n") - new.count(b"\n")
                    if name in used or gain != 3 or len(POINTER.findall(old)) != ptrs or padding < 0:
                        raise ValueError(f"unexpected scalar attribute reader {name}")
                    data = data[:start] + new + b"\n" * padding + data[end:]
                    used[name] = gain
                if used:
                    rewrites[key] = data, used
        changed = {m: rewrites[k][0] for m, k in modules.items() if k in rewrites}
        per_module = {m: sorted(rewrites[modules[m]][1]) for m in changed}
    return changed, dict(modules=per_module, canonical_header_sha256=CANONICAL,
                         originals_sha256=ORIGINAL, template_sha256=digest(TEMPLATE),
                         raw_pointer_types_removed=3 * sum(map(len, per_module.values())))


def checked_oracle(stage):
    ref = ROOT / "evidence/iproute2-attribute-reader-oracle.json"
    proof = json.loads(ref.read_bytes())
    profiles = {r + "/" + c for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    if (stage["originals_sha256"] != ORIGINAL or stage["template_sha256"] != digest(TEMPLATE)
            or stage["canonical_header_sha256"] != CANONICAL or proof["canonical_header_sha256"] != CANONICAL
            or proof["uapi_header_sha256"] != UAPI_SHA256
            or proof["template_sha256"] != stage["template_sha256"] or set(proof["profiles"]) != profiles
            or proof["driver_sha256"] != digest(ROOT / "tests/iproute2-attr-readers/compare.c")
            or proof["probe_sha256"] != digest(ROOT / "scripts/test_iproute2_attr_readers.py")
            or any(v != dict(comparisons=40960, guard_page_comparisons=4, memcheck=True) for v in proof["profiles"].values())
            or any(not names or len(set(names)) != len(names) or set(names) - ORIGINAL.keys() for names in stage["modules"].values())
            or stage["raw_pointer_types_removed"] != sum(map(len, stage["modules"].values())) * 3):
        raise ValueError("IPRoute2 reader source differs from the canonical comparison")
    return dict(canonical_reference=ref.name, report_sha256=digest(ref))
