#!/usr/bin/env python3
"""Rank repeated private C ABI functions with signatures expressible entirely in scalar and pointer types."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from audit_linked_pointers import measure
from build_scalar_ffi import declaration_name
from check_cargo_private_inlines import ROOT, digest
from verify_c_string_sources import syntax_tool


def rank(link, *, variadic=False, alias_chains=False, shared_layouts=False, statics=False):
    raw = link.read_bytes()
    copies = defaultdict(Counter)
    by_signature = defaultdict(Counter)
    scanner = "scalar-alias-chains" if alias_chains else ("variadic-ffi" if variadic else "scalar-ffi")
    if shared_layouts:
        scanner = "shared-layout-ffi"
    if statics:
        scanner = "foreign-pointer-statics"
    tool = syntax_tool(scanner)
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        def capture(archive, module, checksum, data):
            if b'extern "C"' not in data or (variadic and b"..." not in data) or (statics and b"static" not in data):
                return
            name = checksum.hex() + ".rs"
            if name not in copies:
                (directory / name).write_bytes(data)
            copies[name][str(archive)] += 1
        measure(json.loads(raw), inspect_module=capture)
        scanned = json.loads(subprocess.check_output([tool, directory], input=json.dumps(sorted(copies)).encode()))
        for name, rows in scanned.items():
            symbols = Counter(declaration_name(row[0], statics) for row in rows)
            for signature, *_ in rows:
                if symbols[declaration_name(signature, statics)] == 1:
                    by_signature[signature].update(copies[name])
    totals = Counter()
    groups = []
    for signature, counts in by_signature.items():
        pointers = signature.count("*")
        repeated = {key: (n-1)*pointers for key, n in counts.items() if n > 1}
        if repeated:
            totals.update(repeated)
            groups.append(dict(signature=signature, pointer_types=sum(repeated.values()), archives=repeated))
    groups.sort(key=lambda g: (-g["pointer_types"], g["signature"]))
    if raw != link.read_bytes():
        raise ValueError("release changed during FFI inventory")
    result = dict(link_sha256=sha256(raw).hexdigest(), binary_sha256=json.loads(raw)["binary"]["sha256"],
                scanner_source_sha256=digest(ROOT/"tools/private-inlines/src/bin/scalar-ffi.rs"),
                candidate_pointer_types=sum(totals.values()), archives=dict(totals), signatures=groups)
    if variadic:
        result["variadic_scanner_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/variadic-ffi.rs")
    if shared_layouts:
        result["shared_layout_scanner_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/shared-layout-ffi.rs")
    if statics:
        result["static_ffi_scanner_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/foreign-pointer-statics.rs")
    if alias_chains:
        result["alias_chain_scanner_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/scalar-alias-chains.rs")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--alias-chains", action="store_true", help="resolve transitive aliases to absolute core C scalars")
    mode.add_argument("--statics", action="store_true", help="rank imports of identical C pointer objects")
    mode.add_argument("--shared-layouts", action="store_true", help="match declarations referring to identical re-exported Rust types")
    mode.add_argument("--variadic", action="store_true", help="rank C variadic declarations with matching fixed parameter types")
    args = parser.parse_args()
    print(json.dumps(rank(args.link, variadic=args.variadic, alias_chains=args.alias_chains, shared_layouts=args.shared_layouts, statics=args.statics), indent=2, sort_keys=True))
