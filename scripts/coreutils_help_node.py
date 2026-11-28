#!/usr/bin/env python3
"""Replace the six-entry GNU Coreutils documentation lookup on exact compiler inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER
from verify_c_string_sources import syntax_tool

HELPER = ROOT / "compat/coreutils/help_node.rs"
HEADER = ROOT / "work/upstream/coreutils-9.12/src/system.h"
CANONICAL = "c9bfb32c940293ae66d88f5892f0678bcce8089f4884f11096d96aeb6206b0c1"
ORIGINAL = {
    "8056caef687dc4d8052367abd4c8fff3b9863ced47bf54cfaf556b472a2fc302",
    "85d3b385b26542b8617ed404b40cb07e62f56b302c0412e1ced3d9075b0bd666",
}
MARKER = b'unsafe extern "C" fn emit_ancillary_info('


def canonical_source():
    data = HEADER.read_bytes()
    start = data.index(b"emit_ancillary_info (char const *program)")
    end = data.index(b"\n}", start) + 2
    definition = data[start:end]
    if sha256(definition).hexdigest() != CANONICAL:
        raise ValueError("canonical Coreutils help function changed")
    return b"static inline void\n" + definition + b"\n"


def substitute(crate, sources):
    canonical_source()
    helper = HELPER.read_bytes().strip()
    if b"rustbox_help_node" not in helper or POINTER.search(helper):
        raise ValueError("unexpected Coreutils help lookup")
    selected = {}
    changed, counts = {}, {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for module, checksum in sources.items():
            data = (crate / module).read_bytes()
            if MARKER not in data:
                continue
            if sha256(data).hexdigest() != checksum:
                raise ValueError(f"stale compiler source for {module}")
            (root / checksum).write_bytes(data)
            selected.setdefault(checksum, []).append(module)
        keys = sorted(selected)
        if keys:
            scanner = syntax_tool("pointer-functions")
        for offset in range(0, len(keys), 32):
            batch = keys[offset:offset + 32]
            parsed = json.loads(subprocess.check_output([scanner, root], input=json.dumps(batch).encode()))
            if set(parsed) != set(batch):
                raise ValueError("missing Coreutils syntax scan")
            for key, functions in parsed.items():
                data = (root / key).read_bytes()
                matches = [(a,b) for name,a,b,*_ in functions if name == "emit_ancillary_info" and sha256(data[a:b]).hexdigest() in ORIGINAL]
                if not matches:
                    continue
                (a,b), = matches
                original = data[a:b]
                start = original.index(b"    let infomap_0:")
                end = original.index(b"    emit_bug_reporting_address();", start)
                if b"rustbox_help_node" in data:
                    raise ValueError("existing Coreutils help helper name")
                # Nest the helper so its name cannot change the module's Rust or C interface.
                nested = b"\n".join(b"    " + line for line in helper.splitlines())
                replacement = nested + b"\n    let node = rustbox_help_node(unsafe { ::core::ffi::CStr::from_ptr(program) }.to_bytes()).map_or(program, |s| s.as_ptr().cast());\n"
                old = original[start:end]
                padding = old.count(b"\n") - replacement.count(b"\n")
                gain = len(POINTER.findall(old)) - len(POINTER.findall(replacement))
                if padding < 0 or gain <= 0:
                    raise ValueError("invalid GNU Info node source delta")
                result = data[:a+start] + replacement + b"\n"*padding + data[a+end:]
                for module in selected[key]:
                    changed[module] = result
                    counts[module] = gain
    return changed, dict(helper_sha256=digest(HELPER), canonical_function_sha256=CANONICAL,
                         modules=counts, raw_pointer_types_removed=sum(counts.values()))
